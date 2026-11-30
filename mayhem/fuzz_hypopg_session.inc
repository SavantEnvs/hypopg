/*
 * fuzz_hypopg_session — the LLVMFuzzerTestOneInput of the second target (fuzz_hypopg.c built with
 * -DHARNESS_SESSION). The input is a script of one operation per line, drawn from a fixed allow-list
 * of hypopg's SQL interface: every SQL function, both GUCs, the hypopg() / hypopg_list_indexes /
 * hypopg_hidden_indexes listings, plain EXPLAIN over the fixed schema (the planner hooks) and fixed
 * DDL that invalidates hypothetical indexes. Raw SQL never reaches the backend: only the `create`
 * text (hypopg_create_index's own argument, which hypopg accepts only as CREATE INDEX statements)
 * and integer arguments are taken from the input, always as bound parameters. Unknown lines are
 * ignored.
 *
 *   create <CREATE INDEX text>     hypopg_create_index(text)
 *   drop|hide|unhide|size|def <n>  on the n-th index (hypothetical first, then the schema's real ones)
 *   drop_oid|hide_oid|unhide_oid|size_oid|def_oid <oid>   the same on a raw OID
 *   explain <n>   ddl <n>          the n-th fixed EXPLAIN / DDL statement (modulo the list length)
 *   enabled <0|1>   real_oids <0|1>   SET hypopg.enabled / hypopg.use_real_oids
 *   reset   reset_index   unhide_all   list   hidden
 *
 * Successful statements stay in effect for the rest of the input; the whole input runs in one
 * subtransaction that is rolled back at the end (catalog changes, GUCs), followed by hypopg_reset()
 * and hypopg_unhide_all_indexes() for hypopg's backend-local lists.
 */

#define NTH_INDEX \
	"(SELECT oid FROM (SELECT indexrelid AS oid, 0 AS k FROM hypopg() UNION ALL " \
	"SELECT indexrelid, 1 FROM pg_index WHERE indrelid IN (SELECT oid FROM pg_class " \
	"WHERE relnamespace = 'public'::regnamespace)) s ORDER BY k, oid OFFSET $1 LIMIT 1)"

static const char *const ddl_sql[] = {
	"ALTER TABLE t1 DROP COLUMN f",
	"ALTER TABLE t_inc DROP COLUMN c",
	"ALTER TABLE t_inc ADD COLUMN d integer",
	"ALTER TABLE t_inc ALTER COLUMN b TYPE bigint",
	"ALTER TABLE t1 RENAME COLUMN val TO val2",
	"DROP INDEX t1_val_idx",
	"CREATE INDEX ON t1 (n)",
	"CREATE INDEX ON t_inc (a) INCLUDE (b)",
	"TRUNCATE t_inc",
	"ANALYZE t1",
	"DROP TABLE t_inc",
	"DROP TABLE pt",
	"ALTER TABLE pt DETACH PARTITION pt_2",
	"DROP EXTENSION bloom CASCADE",
	"CREATE TABLE t_new (x integer, y text)",
	"INSERT INTO t_inc SELECT i, i, 'z' FROM generate_series(1, 100) i",
};

static void
session_op(const char *op, const char *arg)
{
	Oid			int_t[1] = {INT4OID};
	Oid			oid_t[1] = {OIDOID};
	Oid			text_t[1] = {TEXTOID};
	Datum		v[1];
	int			n = atoi(arg);
	int64		raw = strtoll(arg, NULL, 10);
	static const struct
	{
		const char *name;
		const char *fn;
	}			idx_ops[] = {
		{"drop", "hypopg_drop_index"},
		{"hide", "hypopg_hide_index"},
		{"unhide", "hypopg_unhide_index"},
		{"size", "hypopg_relation_size"},
		{"def", "hypopg_get_indexdef"},
	};

	if (strcmp(op, "create") == 0)
	{
		v[0] = CStringGetTextDatum(arg);
		run_stmt_keep("SELECT * FROM hypopg_create_index($1)", 1, text_t, v, true);
		return;
	}
	for (size_t i = 0; i < lengthof(idx_ops); i++)
	{
		size_t		len = strlen(idx_ops[i].name);

		if (strncmp(op, idx_ops[i].name, len) != 0)
			continue;
		if (op[len] == '\0')
		{
			v[0] = Int32GetDatum(n < 0 ? 0 : n);
			run_stmt_keep(psprintf("SELECT %s(" NTH_INDEX ")", idx_ops[i].fn), 1, int_t, v, true);
			return;
		}
		if (strcmp(op + len, "_oid") == 0)
		{
			v[0] = ObjectIdGetDatum((Oid) raw);
			run_stmt_keep(psprintf("SELECT %s($1)", idx_ops[i].fn), 1, oid_t, v, true);
			return;
		}
	}
	if (strcmp(op, "explain") == 0)
	{
		int			nexplain = 0;
		const char *pick = NULL;

		for (size_t i = 0; i < lengthof(fixed_sql); i++)
			if (strncmp(fixed_sql[i], "EXPLAIN", 7) == 0)
				nexplain++;
		for (size_t i = 0, k = 0; i < lengthof(fixed_sql); i++)
			if (strncmp(fixed_sql[i], "EXPLAIN", 7) == 0 && k++ == (size_t) ((n < 0 ? -n : n) % nexplain))
				pick = fixed_sql[i];
		run_stmt_keep(pick, 0, NULL, NULL, false);
	}
	else if (strcmp(op, "ddl") == 0)
		run_stmt_keep(ddl_sql[(n < 0 ? -n : n) % lengthof(ddl_sql)], 0, NULL, NULL, true);
	else if (strcmp(op, "enabled") == 0)
		run_stmt_keep(n ? "SET hypopg.enabled = on" : "SET hypopg.enabled = off", 0, NULL, NULL, true);
	else if (strcmp(op, "real_oids") == 0)
		run_stmt_keep(n ? "SET hypopg.use_real_oids = on" : "SET hypopg.use_real_oids = off",
					  0, NULL, NULL, true);
	else if (strcmp(op, "reset") == 0)
		run_stmt_keep("SELECT hypopg_reset()", 0, NULL, NULL, true);
	else if (strcmp(op, "reset_index") == 0)
		run_stmt_keep("SELECT hypopg_reset_index()", 0, NULL, NULL, true);
	else if (strcmp(op, "unhide_all") == 0)
		run_stmt_keep("SELECT hypopg_unhide_all_indexes()", 0, NULL, NULL, true);
	else if (strcmp(op, "list") == 0)
	{
		run_stmt_keep(fixed_sql[0], 0, NULL, NULL, false);
		run_stmt_keep("SELECT * FROM hypopg_list_indexes", 0, NULL, NULL, false);
	}
	else if (strcmp(op, "hidden") == 0)
	{
		run_stmt_keep("SELECT * FROM hypopg_hidden_indexes()", 0, NULL, NULL, false);
		run_stmt_keep("SELECT * FROM hypopg_hidden_indexes", 0, NULL, NULL, false);
	}
}

static int
fuzz_one_input(const uint8_t *data, size_t size)
{
	MemoryContext oldcxt = CurrentMemoryContext;
	ResourceOwner oldowner = CurrentResourceOwner;
	MemoryContext cxt;
	char	   *buf;
	char	   *line;
	char	   *save = NULL;

	set_stack_base();
	/* Same text contract as the create_index target: no NUL bytes, valid server encoding. */
	if (memchr(data, 0, size) != NULL ||
		!pg_verifymbstr((const char *) data, (int) size, true))
		return -1;

	BeginInternalSubTransaction(NULL);
	cxt = AllocSetContextCreate(TopTransactionContext, "fuzz input", ALLOCSET_DEFAULT_SIZES);
	MemoryContextSwitchTo(cxt);
	buf = palloc(size + 1);
	memcpy(buf, data, size);
	buf[size] = '\0';

	for (line = strtok_r(buf, "\n", &save); line != NULL; line = strtok_r(NULL, "\n", &save))
	{
		char	   *sp = strchr(line, ' ');

		if (sp != NULL)
			*sp = '\0';
		session_op(line, sp != NULL ? sp + 1 : "");
	}

	MemoryContextSwitchTo(oldcxt);
	MemoryContextDelete(cxt);
	RollbackAndReleaseCurrentSubTransaction();
	MemoryContextSwitchTo(oldcxt);
	CurrentResourceOwner = oldowner;
	/* Clear hypopg's backend-local state so the next input starts from none. */
	run_stmt("SELECT hypopg_reset(), hypopg_unhide_all_indexes()", 0, NULL, NULL);
	return 0;
}
