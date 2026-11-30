-- Fixed schema of the fuzz template data directory (mayhem/build.sh). Statements are separated by
-- blank lines: postgres --single -j ends a command at a semicolon followed by an empty line.
CREATE EXTENSION hypopg;

CREATE EXTENSION bloom;

CREATE TABLE t1 (id integer PRIMARY KEY, val text, ts timestamptz, n numeric, f float8,
                 arr integer[], j jsonb, p point);

INSERT INTO t1 SELECT i, CASE WHEN i % 50 = 0 THEN NULL ELSE 'v' || (i % 1000) END,
       '2020-01-01'::timestamptz + i * interval '1 minute', i % 97, (i % 13) / 13.0,
       ARRAY[i % 10, i % 7], jsonb_build_object('k', i % 10, 'i', i), point(i % 100, i % 37)
  FROM generate_series(1, 5000) i;

CREATE INDEX t1_val_idx ON t1 (val);

CREATE TABLE t_inc (a integer, b integer, c text);

INSERT INTO t_inc SELECT i, i % 5, 'c' || (i % 20) FROM generate_series(1, 5000) i;

CREATE TABLE pt (id integer, val text) PARTITION BY RANGE (id);

CREATE TABLE pt_1 PARTITION OF pt FOR VALUES FROM (0) TO (2500);

CREATE TABLE pt_2 PARTITION OF pt FOR VALUES FROM (2500) TO (5001);

INSERT INTO pt SELECT i, 'v' || (i % 10) FROM generate_series(1, 5000) i;

ANALYZE;
