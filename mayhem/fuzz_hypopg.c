/*
 * fuzz_hypopg_create_index — in-process libFuzzer harness for hypopg.
 *
 * hypopg is a PostgreSQL extension: its only input is SQL inside a backend. This executable IS a
 * PostgreSQL backend (every backend object file, minus main.o, is linked in) driven by libFuzzer's
 * own main(). LLVMFuzzerInitialize:
 *   1. copies the template data directory (built by mayhem/build.sh: initdb + CREATE EXTENSION
 *      hypopg + a fixed schema with data and statistics) into a fresh $TMPDIR (or /tmp, or cwd)
 *      directory,
 *   2. brings up a standalone (single-user) backend on it in this process, with hypopg in
 *      shared_preload_libraries, the way PostgresSingleUserMain and PostgresMain do,
 *   3. opens the transaction and SPI connection every input then runs in.
 *
 * Each input is the text argument of hypopg_create_index(text) — the extension's public entry point
 * for hypothetical CREATE INDEX statements. After it, a fixed set of statements exercises what the
 * created indexes feed: plain EXPLAINs over the fixed schema (hypopg's get_relation_info hook ->
 * hypo_injectHypotheticalIndex), hypopg(), hypopg_get_indexdef(), hypopg_relation_size(),
 * hypopg_hide_index() and hypopg_drop_index().
 *
 * State: every statement runs in an internal subtransaction that is rolled back (the plpgsql
 * EXCEPTION-block pattern), so SQL errors (elog(ERROR) — normal input rejection, not a crash) and
 * catalog/GUC changes do not survive the input; hypopg's own backend-local lists of hypothetical
 * and hidden indexes are cleared with hypopg_reset() and hypopg_unhide_all_indexes() after every
 * input. The template data directory is never written (each process works on its own copy).
 *
 * Built twice by build.sh: with libFuzzer, and with the run-once driver $STANDALONE_FUZZ_MAIN
 * (-DMAYHEM_STANDALONE; the -standalone reproducer).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE				/* nftw() */
#endif
#include "postgres.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <locale.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "access/xact.h"
#include "catalog/pg_type.h"
#include "executor/executor.h"
#include "executor/spi.h"
#include "mb/pg_wchar.h"
#include "libpq/pqsignal.h"
#include "miscadmin.h"
#include "postmaster/postmaster.h"
#include "storage/ipc.h"
#include "storage/pg_shmem.h"
#include "storage/proc.h"
#include "storage/procsignal.h"
#include "utils/guc.h"
#include "utils/timeout.h"
#include "tcop/tcopprot.h"
#include "utils/builtins.h"
#include "utils/memutils.h"
#include "utils/ps_status.h"
#include "utils/resowner.h"
#include "utils/snapmgr.h"

/* Defined by src/backend/main/main.c, which this executable replaces. */
const char *progname;
bool		reached_main = false;

int			LLVMFuzzerInitialize(int *argc, char ***argv);
int			LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/*
 * hypopg's objects are linked into this executable (build.sh), so PostgreSQL's dlopen() of
 * "$libdir/hypopg.so" (shared_preload_libraries, and every hypopg SQL function) is answered with the
 * main program: dlsym() then finds hypopg's Pg_magic_func, _PG_init and SQL functions here, in the
 * one instrumented module. Every other library (bloom.so) is dlopen'ed normally.
 */
void	   *__real_dlopen(const char *file, int mode);
void	   *__wrap_dlopen(const char *file, int mode);

void *
__wrap_dlopen(const char *file, int mode)
{
	if (file != NULL)
	{
		const char *base = strrchr(file, '/');

		base = base ? base + 1 : file;
		if (strcmp(base, "hypopg.so") == 0 || strcmp(base, "hypopg") == 0)
			return __real_dlopen(NULL, mode);
	}
	return __real_dlopen(file, mode);
}

/*
 * PostgreSQL keeps a small System V segment as a data-directory interlock (sysv_shmem.c). Sandboxed
 * runners may not offer System V IPC, and this process is the only backend, so the shm* calls are
 * wrapped (-Wl,--wrap in build.sh) with private anonymous shared mappings: no kernel IPC objects.
 */
#include <sys/mman.h>

#define FAKE_SHM_MAX 8
static struct
{
	int			id;
	size_t		size;
	void	   *addr;
}			fake_shm[FAKE_SHM_MAX];
static int	fake_shm_next_id = 1;

int			__wrap_shmget(key_t key, size_t size, int flags);
void	   *__wrap_shmat(int id, const void *addr, int flags);
int			__wrap_shmdt(const void *addr);
int			__wrap_shmctl(int id, int cmd, struct shmid_ds *buf);

int
__wrap_shmget(key_t key, size_t size, int flags)
{
	(void) key;
	if (!(flags & IPC_CREAT))
	{
		errno = ENOENT;			/* no segment left over from another process */
		return -1;
	}
	for (int i = 0; i < FAKE_SHM_MAX; i++)
		if (fake_shm[i].id == 0)
		{
			fake_shm[i].id = fake_shm_next_id++;
			fake_shm[i].size = size;
			fake_shm[i].addr = NULL;
			return fake_shm[i].id;
		}
	errno = ENOSPC;
	return -1;
}

void *
__wrap_shmat(int id, const void *addr, int flags)
{
	(void) addr;
	(void) flags;
	for (int i = 0; i < FAKE_SHM_MAX; i++)
		if (fake_shm[i].id == id && id != 0)
		{
			void	   *p = mmap(NULL, fake_shm[i].size, PROT_READ | PROT_WRITE,
								 MAP_SHARED | MAP_ANONYMOUS, -1, 0);

			if (p == MAP_FAILED)
				return (void *) -1;
			fake_shm[i].addr = p;
			return p;
		}
	errno = EINVAL;
	return (void *) -1;
}

int
__wrap_shmdt(const void *addr)
{
	for (int i = 0; i < FAKE_SHM_MAX; i++)
		if (fake_shm[i].addr != NULL && fake_shm[i].addr == addr)
		{
			munmap(fake_shm[i].addr, fake_shm[i].size);
			fake_shm[i].addr = NULL;
			return 0;
		}
	errno = EINVAL;
	return -1;
}

int
__wrap_shmctl(int id, int cmd, struct shmid_ds *buf)
{
	for (int i = 0; i < FAKE_SHM_MAX; i++)
		if (fake_shm[i].id == id && id != 0)
		{
			if (cmd == IPC_STAT && buf != NULL)
			{
				memset(buf, 0, sizeof(*buf));
				buf->shm_segsz = fake_shm[i].size;
				buf->shm_nattch = fake_shm[i].addr ? 1 : 0;
			}
			/* IPC_RMID: the mapping goes away with shmdt or the process. */
			return 0;
		}
	errno = EINVAL;
	return -1;
}

static char datadir[MAXPGPATH];
static char exe_path[MAXPGPATH];
/* The working directory the runner started us in (see enter_datadir/leave_datadir). */
static char orig_cwd[MAXPGPATH];
static int	fuzz_one_input(const uint8_t *data, size_t size);


/* Statements run after every input, over whatever hypothetical indexes it created. */
static const char *const fixed_sql[] = {
	"SELECT indexrelid, indexname, indrelid, innatts, indkey, indexprs, indpred, amid, "
	"hypopg_get_indexdef(indexrelid), hypopg_relation_size(indexrelid) FROM hypopg()",
	"SELECT * FROM hypopg_list_indexes",
	"EXPLAIN SELECT * FROM t1 WHERE id = 42",
	"EXPLAIN SELECT id FROM t1 WHERE id BETWEEN 10 AND 20 ORDER BY id",
	"EXPLAIN SELECT * FROM t1 WHERE val = 'v42'",
	"EXPLAIN SELECT * FROM t1 WHERE val LIKE 'v1%' ORDER BY val DESC NULLS LAST LIMIT 5",
	"EXPLAIN SELECT * FROM t1 WHERE lower(val) = 'v7' AND n > 3",
	"EXPLAIN SELECT * FROM t1 WHERE ts > '2020-01-02' AND f < 0.5",
	"EXPLAIN SELECT * FROM t1 WHERE arr @> '{3}'",
	"EXPLAIN SELECT * FROM t1 WHERE j @> '{\"k\": 3}'",
	"EXPLAIN SELECT * FROM t1 WHERE p <@ box '((0,0),(10,10))'",
	"EXPLAIN SELECT count(*) FROM t1 WHERE val IS NULL",
	"EXPLAIN SELECT * FROM t1 WHERE id = 5 AND val = 'v5' AND n = 5",
	"EXPLAIN SELECT * FROM t1 WHERE id = 5 AND n = 5",
	"EXPLAIN SELECT a, b, c FROM t_inc WHERE a = 5",
	"EXPLAIN SELECT a, b FROM t_inc WHERE a > 10 AND b < 3 ORDER BY a, b",
	"EXPLAIN SELECT * FROM t_inc WHERE c = 'c1' AND b = 2",
	"EXPLAIN SELECT * FROM pt WHERE id = 5",
	"EXPLAIN SELECT * FROM pt WHERE val = 'v3' AND id < 100",
	"EXPLAIN SELECT * FROM t1 JOIN t_inc ON t1.id = t_inc.a WHERE t_inc.b = 1",
	"EXPLAIN UPDATE t1 SET val = 'x' WHERE id = 3",
	"SELECT hypopg_hide_index(indexrelid) FROM hypopg()",
	"SELECT * FROM hypopg_hidden_indexes()",
	"EXPLAIN SELECT * FROM t1 WHERE id = 42",
	"SELECT hypopg_drop_index(indexrelid) FROM hypopg()",
	"EXPLAIN SELECT * FROM t_inc WHERE a = 5",
};

/*
 * Run one statement in its own subtransaction. An ERROR raised by the statement is SQL-level
 * rejection: it is discarded, the subtransaction rolled back, and the next statement runs. On
 * success the subtransaction is rolled back too, unless `keep` (then its effects stay visible to
 * the rest of the input, inside the input's enclosing subtransaction).
 */
static void
run_stmt_keep(const char *sql, int nargs, Oid *argtypes, Datum *values, bool keep)
{
	MemoryContext oldcontext = CurrentMemoryContext;
	ResourceOwner oldowner = CurrentResourceOwner;
	bool		failed = false;

	BeginInternalSubTransaction(NULL);
	MemoryContextSwitchTo(oldcontext);
	PG_TRY();
	{
		if (nargs > 0)
			SPI_execute_with_args(sql, nargs, argtypes, values, NULL, false, 0);
		else
			SPI_execute(sql, false, 0);
	}
	PG_CATCH();
	{
		MemoryContextSwitchTo(oldcontext);
		FlushErrorState();
		failed = true;
	}
	PG_END_TRY();
	if (keep && !failed)
		ReleaseCurrentSubTransaction();
	else
		RollbackAndReleaseCurrentSubTransaction();
	MemoryContextSwitchTo(oldcontext);
	CurrentResourceOwner = oldowner;
}

static void
run_stmt(const char *sql, int nargs, Oid *argtypes, Datum *values)
{
	run_stmt_keep(sql, nargs, argtypes, values, false);
}

#ifndef HARNESS_SESSION
static int
fuzz_one_input(const uint8_t *data, size_t size)
{
	MemoryContext cxt;
	MemoryContext oldcxt;
	char	   *sql;
	Oid			argtypes[1] = {TEXTOID};
	Datum		values[1];

	/*
	 * The input becomes a text value: text cannot hold NUL bytes and must be valid in the server
	 * encoding (UTF8), which PostgreSQL verifies on every client string before it reaches SQL.
	 */
	set_stack_base();
	if (memchr(data, 0, size) != NULL ||
		!pg_verifymbstr((const char *) data, (int) size, true))
		return -1;

	cxt = AllocSetContextCreate(TopTransactionContext, "fuzz input", ALLOCSET_DEFAULT_SIZES);
	oldcxt = MemoryContextSwitchTo(cxt);
	sql = palloc(size + 1);
	memcpy(sql, data, size);
	sql[size] = '\0';
	values[0] = CStringGetTextDatum(sql);

	run_stmt("SELECT * FROM hypopg_create_index($1)", 1, argtypes, values);
	for (size_t i = 0; i < lengthof(fixed_sql); i++)
		run_stmt(fixed_sql[i], 0, NULL, NULL);
	/* Clear hypopg's backend-local state so the next input starts from none. */
	run_stmt("SELECT hypopg_reset(), hypopg_unhide_all_indexes()", 0, NULL, NULL);

	MemoryContextSwitchTo(oldcxt);
	MemoryContextDelete(cxt);
	return 0;
}
#else
#include "fuzz_hypopg_session.inc"
#endif

/*
 * PostgreSQL resolves its files relative to the data directory (it normally chdirs there for
 * good). This process is also the fuzzer, and the fuzzing runner may write files relative to the
 * cwd it started us in (corpus, artifacts, coverage and sanitizer logs) and read them back after
 * we exit, while the scratch data directory is deleted at exit. So the backend is in its data
 * directory only while an input runs, and the process is back in the runner's cwd otherwise:
 * between inputs and from the start of exit processing (exit_in_datadir runs PostgreSQL's
 * exit callbacks in the data directory, then remove_datadir returns to the runner's cwd).
 */
static void
enter_datadir(void)
{
	if (chdir(datadir) != 0)
	{
		fprintf(stderr, "could not chdir to %s: %s\n", datadir, strerror(errno));
		abort();
	}
}

static void
leave_datadir(void)
{
	if (chdir(orig_cwd) != 0)
	{
		fprintf(stderr, "could not chdir to %s: %s\n", orig_cwd, strerror(errno));
		abort();
	}
}

static void
exit_in_datadir(void)
{
	if (datadir[0] != '\0' && getpid() == MyProcPid)
		(void) chdir(datadir);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	int			rc;

	/*
	 * A runner that calls LLVMFuzzerTestOneInput without LLVMFuzzerInitialize (its own driver, not
	 * libFuzzer's main) still gets a live backend: bring it up on the first input.
	 */
	if (!reached_main)
	{
		static char *fake_argv0[] = {NULL, NULL};
		int			fake_argc = 1;
		char	  **fake_argv = fake_argv0;

		fake_argv0[0] = (char *) FUZZ_OUT_DIR "/fuzz/bin/" FUZZ_EXE_NAME;
		LLVMFuzzerInitialize(&fake_argc, &fake_argv);
	}
	enter_datadir();
	rc = fuzz_one_input(data, size);
	leave_datadir();
	return rc;
}

/* "<flag><cwd>/<rel>", malloc'ed (runs before PostgreSQL's memory contexts exist). */
static char *
psprintf_free_cwd(const char *cwd, const char *flag, const char *rel)
{
	size_t		len = strlen(flag) + strlen(cwd) + strlen(rel) + 2;
	char	   *r = malloc(len);

	snprintf(r, len, "%s%s/%s", flag, cwd, rel);
	return r;
}

static int
rm_entry(const char *path, const struct stat *sb, int flag, struct FTW *ftw)
{
	(void) sb;
	(void) flag;
	(void) ftw;
	return remove(path);
}

static void
remove_datadir(void)
{
	if (datadir[0] == '\0' || getpid() != MyProcPid)
		return;
	if (orig_cwd[0] != '\0')
		(void) chdir(orig_cwd);
	(void) nftw(datadir, rm_entry, 32, FTW_DEPTH | FTW_PHYS);
	datadir[0] = '\0';
}

/* Copy the template data directory tree (regular files and directories only) into datadir. */
static size_t copy_src_len;

static int
copy_entry(const char *path, const struct stat *sb, int flag, struct FTW *ftw)
{
	char		dst[MAXPGPATH];
	char		buf[65536];
	int			in,
				out;
	ssize_t		n;

	(void) ftw;
	snprintf(dst, sizeof(dst), "%s%s", datadir, path + copy_src_len);
	if (flag == FTW_D)
		return (mkdir(dst, 0700) == 0 || errno == EEXIST) ? 0 : -1;
	if (flag != FTW_F || !S_ISREG(sb->st_mode))
		return 0;
	in = open(path, O_RDONLY);
	if (in < 0)
		return -1;
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (out < 0)
	{
		close(in);
		return -1;
	}
	while ((n = read(in, buf, sizeof(buf))) > 0)
		if (write(out, buf, n) != n)
		{
			n = -1;
			break;
		}
	close(in);
	close(out);
	return n < 0 ? -1 : 0;
}

static bool
dir_exists(const char *path)
{
	struct stat st;

	return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/*
 * The executable lives at <out>/fuzz/bin/, the template data directory at <out>/pgdata-template
 * (see build.sh). Found from /proc/self/exe; FUZZ_OUT_DIR (the build-time location) is the fallback
 * for a runner that starts the executable through a different path.
 */
static void
locate_install(char *tmpl, size_t tmpllen, const char *argv0)
{
	char		exe[MAXPGPATH];
	ssize_t		n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	char	   *slash;

	if (n > 0)
	{
		exe[n] = '\0';
		strlcpy(exe_path, exe, sizeof(exe_path));
		slash = strrchr(exe, '/');
		*slash = '\0';
		snprintf(tmpl, tmpllen, "%s/../../pgdata-template", exe);
		if (dir_exists(tmpl))
			return;
	}
	/*
	 * Started from a copy or a staged path (a runner may do that): use the installed executable,
	 * named at build time, so PostgreSQL's find_my_exec and $libdir (hypopg.so) still resolve.
	 */
	(void) argv0;
	snprintf(tmpl, tmpllen, "%s/pgdata-template", FUZZ_OUT_DIR);
	snprintf(exe_path, sizeof(exe_path), "%s/fuzz/bin/%s", FUZZ_OUT_DIR, FUZZ_EXE_NAME);
}

/*
 * The backend chdirs into its data directory during initialization, so relative paths in
 * libFuzzer's arguments (corpus dirs, input files, -artifact_prefix=...) are made absolute against
 * the original working directory first, and crash artifacts default to that directory. libFuzzer
 * parses its flags after LLVMFuzzerInitialize, so the rewritten argv is what it uses.
 */
static void
absolutize_args(int *argcp, char ***argvp)
{
	static const char *const path_flags[] = {
		"-artifact_prefix=", "-exact_artifact_path=", "-dict=", "-merge_control_file=",
		"-features_dir=", "-mutation_graph_file=", "-stop_file=",
	};
	int			argc = *argcp;
	char	  **argv = *argvp;
	char		cwd[MAXPGPATH];
	bool		have_prefix = false;
	char	  **out = malloc(sizeof(char *) * (argc + 2));
	int			n = 0;

	if (getcwd(cwd, sizeof(cwd)) == NULL)
	{
		perror("getcwd");
		exit(1);
	}
	out[n++] = argv[0];
	for (int i = 1; i < argc; i++)
	{
		char	   *a = argv[i];
		char	   *r = a;

		if (a[0] != '-' && a[0] != '/')
			r = psprintf_free_cwd(cwd, "", a);
		else if (a[0] == '-')
		{
			for (size_t k = 0; k < lengthof(path_flags); k++)
			{
				size_t		fl = strlen(path_flags[k]);

				if (strncmp(a, path_flags[k], fl) == 0)
				{
					if (k == 0)
						have_prefix = true;
					if (a[fl] != '/' && a[fl] != '\0')
					{
						char		flag[64];

						strlcpy(flag, a, fl + 1);
						r = psprintf_free_cwd(cwd, flag, a + fl);
					}
				}
			}
		}
		out[n++] = r;
	}
#ifndef MAYHEM_STANDALONE
	if (!have_prefix)
		out[n++] = psprintf_free_cwd(cwd, "-artifact_prefix=", "");
#endif
	out[n] = NULL;
	*argcp = n;
	*argvp = out;
}

/*
 * PostgreSQL is built with --enable-cassert (mayhem/Dockerfile), so MEMORY_CONTEXT_CHECKING puts a
 * sentinel byte after every palloc chunk and checks it when the chunk is pfree'd or its context is
 * reset or deleted. ASan cannot see these overruns: palloc carves its chunks out of large malloc
 * blocks. A failed check is only an elog(WARNING) ("detected write past chunk end in ...", "problem
 * in alloc set ..."), which would scroll by unnoticed, so this hook turns exactly those reports
 * into an abort() — a real crash with the backtrace of the pfree/reset that found the overrun.
 * Every other message is dropped (the session is quiet: errors are caught per statement).
 */
static int
is_memory_check_report(const ErrorData *edata)
{
	const char *m = edata->message_id;

	if (m == NULL)
		return 0;
	return strstr(m, "write past chunk end") != NULL ||
		strncmp(m, "problem in alloc set", 20) == 0 ||
		strncmp(m, "problem in Generation", 21) == 0 ||
		strncmp(m, "problem in slab", 15) == 0 ||
		strncmp(m, "problem in Bump", 15) == 0;
}

static void
fuzz_emit_log_hook(ErrorData *edata)
{
	if (edata->elevel == WARNING && is_memory_check_report(edata))
	{
		fprintf(stderr, "MEMORY_CONTEXT_CHECKING: %s\n", edata->message ? edata->message : edata->message_id);
		fflush(stderr);
		abort();
	}
	edata->output_to_server = false;
}

static void
set_guc(const char *name, const char *value)
{
	SetConfigOption(name, value, PGC_POSTMASTER, PGC_S_ARGV);
}

/*
 * Bring up a standalone (single-user) backend in this process, as PostgresSingleUserMain and
 * PostgresMain do, and open the transaction the inputs run in. libFuzzer's own main() (or the
 * standalone run-once driver) then calls LLVMFuzzerTestOneInput inside that live session.
 */
int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	char		tmpl[MAXPGPATH];
	char		cwd[MAXPGPATH];
	const char *tmpdir = getenv("TMPDIR");
	const char *bases[3];
	int			nbases = 0;

	/*
	 * checkDataDir() sets the process umask to 077 for PostgreSQL's data files. Under 077 every
	 * corpus entry and crash artifact libFuzzer writes would be owner-only, which Mayhem cannot read
	 * back (the run fails with "An internal error occurred" before fuzzing starts), so the original
	 * umask is restored once the backend is up. The backend creates its own files with explicit modes.
	 */
	mode_t		saved_umask = umask(022);

	umask(saved_umask);
	absolutize_args(argc, argv);
	if (getcwd(orig_cwd, sizeof(orig_cwd)) == NULL)
	{
		perror("getcwd");
		exit(1);
	}
	reached_main = true;
	progname = "postgres";
	MyProcPid = getpid();

	/* 1. A private, writable copy of the template data directory. */
	locate_install(tmpl, sizeof(tmpl), (*argv)[0]);
	if (tmpdir != NULL && tmpdir[0] != '\0')
		bases[nbases++] = tmpdir;
	bases[nbases++] = "/tmp";
	if (getcwd(cwd, sizeof(cwd)) != NULL)
		bases[nbases++] = cwd;
	for (int i = 0; i < nbases && datadir[0] == '\0'; i++)
	{
		snprintf(datadir, sizeof(datadir), "%s/hypopg-fuzz-XXXXXX", bases[i]);
		if (mkdtemp(datadir) == NULL)
			datadir[0] = '\0';
	}
	if (datadir[0] == '\0')
	{
		fprintf(stderr, "could not create a scratch data directory\n");
		exit(1);
	}
	atexit(remove_datadir);
	copy_src_len = strlen(tmpl);
	if (nftw(tmpl, copy_entry, 32, FTW_PHYS) != 0 || chmod(datadir, 0700) != 0)
	{
		fprintf(stderr, "could not copy %s to %s: %s\n", tmpl, datadir, strerror(errno));
		exit(1);
	}

	/* What main.c does before dispatching to PostgresSingleUserMain. */
	MemoryContextInit();
	set_pglocale_pgservice(exe_path, PG_TEXTDOMAIN("postgres"));
	setlocale(LC_COLLATE, "C");
	setlocale(LC_CTYPE, "C");
	setlocale(LC_MESSAGES, "C");
	setlocale(LC_MONETARY, "C");
	setlocale(LC_NUMERIC, "C");
	setlocale(LC_TIME, "C");
	unsetenv("LC_ALL");

	/* PostgresSingleUserMain. */
	InitStandaloneProcess(exe_path);
	InitializeGUCOptions();
	set_guc("fsync", "off");
	set_guc("shared_preload_libraries", "hypopg");
	set_guc("shared_buffers", "16MB");
	set_guc("dynamic_shared_memory_type", "mmap");
	set_guc("huge_pages", "off");
	/*
	 * Quiet session: notices and logs are noise here; errors are caught per statement. WARNINGs
	 * still reach fuzz_emit_log_hook, which aborts on a memory-context check report and drops
	 * everything else.
	 */
	set_guc("client_min_messages", "error");
	set_guc("log_min_messages", "warning");
	emit_log_hook = fuzz_emit_log_hook;
	if (!SelectConfigFiles(datadir, progname))
		exit(1);
	checkDataDir();
	ChangeToDataDir();
	CreateDataDirLockFile(false);
	LocalProcessControlFile(false);
	process_shared_preload_libraries();
	InitializeMaxBackends();
	process_shmem_requests();
	InitializeShmemGUCs();
	InitializeWalConsistencyChecking();
	CreateSharedMemoryAndSemaphores();

	/*
	 * The System V segment is only an interlock; mark it for removal now so it disappears when the
	 * process exits, however it exits (a crash skips PostgreSQL's own cleanup).
	 */
	if (UsedShmemSegID != 0)
		(void) shmctl((int) UsedShmemSegID, IPC_RMID, NULL);
	PgStartTime = GetCurrentTimestamp();
	InitProcess();

	/* PostgresMain, up to its command loop. */
	SetProcessingMode(InitProcessing);
	InitializeTimeouts();
	pqsignal(SIGPIPE, SIG_IGN);
	pqsignal(SIGUSR1, procsignal_sigusr1_handler);
	pqsignal(SIGUSR2, SIG_IGN);
	pqsignal(SIGFPE, FloatExceptionHandler);
	pqsignal(SIGCHLD, SIG_DFL);
	BaseInit();
	sigprocmask(SIG_SETMASK, &UnBlockSig, NULL);
	InitPostgres("postgres", InvalidOid, "fuzz", InvalidOid, INIT_PG_LOAD_SESSION_LIBS, NULL);
	SetProcessingMode(NormalProcessing);
	whereToSendOutput = DestNone;

	/* The transaction every input runs in (each statement in its own subtransaction). */
	StartTransactionCommand();
	PushActiveSnapshot(GetTransactionSnapshot());
	if (SPI_connect() != SPI_OK_CONNECT)
		elog(FATAL, "SPI_connect failed");

	/* Registered after PostgreSQL's own atexit callback, so it runs before it. */
	atexit(exit_in_datadir);
	leave_datadir();
	umask(saved_umask);
	return 0;
}
