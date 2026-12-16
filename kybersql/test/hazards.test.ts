// The hazards of the delta path's probe, named one at a time: after each write, the live result is a fresh run's, as the same role and settings. A database of its own, with probation, checks and scrubbing off, so that what is held against a run is the probe's work alone. Then the probe fuzz (bench/probe-fuzz.ts) for a few seeds.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { after, before, describe, test } from "node:test";
import { Postgres } from "./reference/index.ts";
import { dropWithWorker, faultsTest, liveSkip, onRing, restartWorker, sameAsRun, sleep } from "./helpers.ts";

const url = process.env.KYBER_TEST_PG;
const skip = await liveSkip(url);

type Server = { reruns: number; deltas: number; probes: number; delta_breaks: number; delta_checks: number; delta_revalidations: number; delta_rests: number };
type As = { role: string; settings: Record<string, string> };

describe("the delta path's hazards", { skip }, () => {
  const name = "kyber_test_hazards";
  const db = url ? Object.assign(new URL(url), { pathname: `/${name}` }).href : "";
  const admin = new Postgres(url!, { max: 1 });
  const sql = new Postgres(db, { max: 4 });
  const server = async () => JSON.parse(((await sql.query<{ s: string }>("select kyber.server() as s")) as [{ s: string }])[0].s) as Server;
  const drop = async () => {
    await admin.query(`select pg_terminate_backend(pid) from pg_stat_activity where datname = '${name}' and backend_type = 'kyber worker'`);
    for (let i = 0; i < 100 && (await admin.query(`select 1 from pg_replication_slots where database = '${name}' and active`)).length > 0; i++) await sleep(50);
    await dropWithWorker(admin, name);
  };
  before(async () => {
    await drop();
    await admin.query(`create database ${name} template template0`);
    for (const setting of ["kyber.delta_probation = 0", "kyber.delta_check_seconds = 0", "kyber.delta_scrub_share = 0"]) await admin.query(`alter database ${name} set ${setting}`);
    await sql.query("create extension kyber");
    await sql.query("do $$ begin if not exists (select from pg_roles where rolname = 'kyber_hazard_user') then create role kyber_hazard_user nologin; end if; end $$");
  });
  after(async () => {
    try {
      await sql.end();
      await drop();
    } finally {
      await admin.end();
    }
  });

  /** Runs each write, a statement or a transaction of several, and holds the live result against a fresh run after each. `path` says whether some write must be probed, or none may be. */
  const scenario = async (setup: string[], text: string, writes: (string | string[])[], path: boolean, as?: As) => {
    for (const s of setup) await sql.query(s);
    // No autovacuum on any table here: a batch waits for decoding to catch up with each invalidation it takes in, autovacuum's too, and after four passes sends its writes to runs.
    await sql.query(
      "do $$ declare r regclass; begin for r in select c.oid from pg_class c join pg_namespace n on n.oid = c.relnamespace where c.relkind = 'r' and n.nspname not in ('pg_catalog', 'information_schema', 'kyber') and n.nspname !~ '^pg_toast' and not coalesce(c.reloptions, '{}') @> '{autovacuum_enabled=false}' loop execute format('alter table %s set (autovacuum_enabled = false, toast.autovacuum_enabled = false)', r); end loop; end $$",
    );
    const fresh = () =>
      as
        ? sql.transaction(async (tx) => {
            for (const [k, v] of Object.entries(as.settings)) await tx.query("select set_config($1, $2, true)", [k, v]);
            await tx.query(`set local role ${as.role}`);
            return await tx.query(text);
          })
        : sql.query(text);
    const live = await (as ? sql.as(as) : sql).watch(text, []);
    await live.sync();
    const a = await server();
    for (const write of writes) {
      if (typeof write === "string") await sql.query(write);
      else await sql.transaction(async (tx) => {
        for (const q of write) await tx.query(q);
      });
      await live.sync();
      assert.deepEqual(live.data, await fresh(), `after ${write}`);
    }
    const b = await server();
    // What the worker counted besides, so that a write that ran says why: an invalidation it took in, a probe that broke, a rest.
    const counted = ["reruns", "probes", "delta_revalidations", "delta_breaks", "delta_rests", "delta_queries"].map((k) => `${k} ${(b as Record<string, number>)[k]! - (a as Record<string, number>)[k]!}`).join(", ");
    if (path) assert.ok(b.deltas > a.deltas, `the path took some of them: ${counted}`);
    else assert.equal(b.probes, a.probes, "the statement stays on runs");
    assert.equal(live.repairCount, 0);
    await live.close();
  };

  // The commit ring holds a run's WatchLocks in shared memory of a fixed size. A run whose locks find no room hears every change to the tables it read instead, until a run's find room: a build for tests (-DKYBER_FAULTS) gives every run's none.
  faultsTest("a run whose WatchLocks find no room hears every change to the tables it read, on the path and off it", {}, async () => {
    // The worker reads the setting when it starts. Logical decoding takes no WatchLocks: there the same writes reach the queries through their read sets.
    const restart = () => restartWorker(admin, name);
    await admin.query(`alter database ${name} set kyber.watch_faults = on`);
    await restart();
    try {
      const setup = ["create table wf1 (id int primary key, owner int, v int)", "create table wo1 (id int primary key, name text)", "create index on wf1 (owner)", "insert into wo1 values (1, 'one'), (2, 'two')", "insert into wf1 select g, g % 5, 1 + g % 2 from generate_series(1, 500) g", "analyze wf1, wo1"];
      const writes = ["insert into wf1 values (1001, 3, 1)", "update wf1 set owner = 3 where id = 4", "update wf1 set owner = 4 where id = 8", "update wf1 set v = 2 where id = 13", "update wo1 set name = 'zwei' where id = 2", "delete from wf1 where id = 18", "insert into wo1 values (3, 'three')", "update wf1 set v = 3 where id = 23"];
      await scenario(setup, "select f.id, f.v, o.name from wf1 f join wo1 o on o.id = f.v where f.owner = 3 order by f.id", writes, true);
      await scenario([], "select owner, count(*)::int4 as n, sum(v)::int4 as s from wf1 where owner in (2, 3) group by owner order by owner", ["insert into wf1 values (1002, 2, 5)", "update wf1 set owner = 3 where id = 9", "update wf1 set v = 7 where id = 28", "delete from wf1 where id = 33", "update wf1 set owner = 1 where id = 37"], true);
    } finally {
      await admin.query(`alter database ${name} reset kyber.watch_faults`);
      await restart();
    }
  });

  // A run's WatchLocks on rows spread over many pages, a few on each, take its table whole past a number of rows: the table's every change then reaches the query, through its filter.
  test("a run that reads more rows of a table than its WatchLocks keep, a few on each page, watches the table whole", async () => {
    // Logical decoding takes no WatchLocks: there the same writes reach the query through its read set.
    const ring = await onRing(sql);
    const escalations = async () => (ring ? (JSON.parse(((await sql.query<{ c: string }>("select kyber.core_info() as c")) as [{ c: string }])[0].c).watch_total_escalations as number) : 0);
    const before = await escalations();
    // Five rows a page on 250 pages: too few on any page to take the page, and too few pages to take the table by its pages.
    await scenario(
      ["create table wt1 (id int primary key, owner int, v int, pad text)", "insert into wt1 select g, g % 6, 0, repeat('x', 200) from generate_series(1, 7500) g", "create index on wt1 (owner)", "grant select on wt1 to kyber_hazard_user", "analyze wt1"],
      "select id, v from wt1 where owner = 3 order by id",
      ["update wt1 set v = 1 where id = 3", "update wt1 set owner = 3 where id = 4", "insert into wt1 values (9001, 3, 0, 'y')", "update wt1 set owner = 4 where id = 9", "update wt1 set v = 2 where id = 15", "delete from wt1 where id = 21", "update wt1 set v = 5 where id = 22"],
      true,
      { role: "kyber_hazard_user", settings: { enable_seqscan: "off", enable_bitmapscan: "off" } },
    );
    if (ring) assert.ok((await escalations()) > before, "its WatchLocks took the table whole");
  });

  // What a probe reads beside its key's rows stays the query's until its next run: on the commit ring as WatchLocks, on logical decoding as its read set's. Probes that each read a partner none of it covers would hold more and more, so once they have added as much as the query's last run read, and a floor (256 WatchLocks, or 8 kB of read set), the query runs.
  test("probes that keep reading new partners send their query to a run before what they add outgrows what its run read", async () => {
    // Partners of about 530 bytes, 15 to a page, so that a WatchLock on each stays a lock on its row: 16 on a page take the page.
    for (const s of ["create table wa_org (id int primary key, name text)", "create table wa_item (id int primary key, owner int, org int)", "create index on wa_item (owner)", "insert into wa_org select g, 'org ' || g || repeat('x', 500) from generate_series(1, 2000) g", "insert into wa_item select g, g % 50, g from generate_series(1, 500) g", "grant select on wa_org, wa_item to kyber_hazard_user", "analyze wa_org, wa_item"]) await sql.query(s);
    const text = "select i.id, left(o.name, 12) as name from wa_item i join wa_org o on o.id = i.org where i.owner = 1 order by i.id";
    const fresh = () =>
      sql.transaction(async (tx) => {
        for (const [k, v] of Object.entries(byIndex.settings)) await tx.query("select set_config($1, $2, true)", [k, v]);
        await tx.query(`set local role ${byIndex.role}`);
        return await tx.query(text);
      });
    const live = await sql.as(byIndex).watch(text, []);
    await live.sync();
    const a = await server();
    const writes = 300;
    for (let i = 0; i < writes; i++) {
      await sql.query(`update wa_item set org = ${1000 + i} where id = 1`);
      await live.sync();
      if (i % 50 === 49) assert.deepEqual(live.data, await fresh(), `after ${i + 1} writes`);
    }
    assert.deepEqual(live.data, await fresh());
    const b = await server();
    const runs = b.reruns - a.reruns;
    // Each write moves one row's partner, which its probe reads by key: a probe answers it, or a run once the probes' additions pass the bound, a hundred probes at least after the last.
    // More runs than that say which way they came: the breaker, a check or a revalidation, a rest, or none of these (15 once on the commit ring, in CI).
    const besides = { breaks: b.delta_breaks - a.delta_breaks, checks: b.delta_checks - a.delta_checks, revalidations: b.delta_revalidations - a.delta_revalidations, rests: b.delta_rests - a.delta_rests, probes: b.probes - a.probes };
    assert.ok(runs >= 1, "a run took what the probes added anew");
    assert.ok(runs <= writes / 100, `${runs} runs ${JSON.stringify(besides)}`);
    assert.ok(b.deltas - a.deltas >= writes - runs, `${b.deltas - a.deltas} of ${writes} by the path`);
    assert.equal(live.repairCount, 0);
    await live.close();
  });

  test("a new join partner is read, then changes", () =>
    scenario(
      ["create table o1 (id int primary key, name text)", "create table i1 (id int primary key, owner int, org int)", "create index on i1 (owner)", "insert into o1 values (1, 'one'), (2, 'two'), (3, 'three')", "insert into i1 select g, g % 3, 1 from generate_series(1, 30) g", "analyze o1, i1"],
      "select i.id, o.name from i1 i join o1 o on o.id = i.org where i.owner = 1 order by i.id",
      ["update i1 set org = 2 where id = 1", "update o1 set name = 'zwei' where id = 2", "update i1 set org = 3 where id = 4", "update o1 set name = 'drei' where id = 3", "update o1 set name = 'eins' where id = 1", "delete from o1 where id = 3", "insert into o1 values (3, 'back')", ["update i1 set org = 2 where id = 7", "update o1 set name = 'both' where id = 2"]],
      true,
    ));

  test("a policy's subquery no run has reached yet", () =>
    scenario(
      ["create table m2 (room int, u int, primary key (room, u))", "create table msg2 (id int primary key, room int, body text)", "create index on msg2 (room, id)", "alter table msg2 enable row level security", "create policy p2 on msg2 using (exists (select 1 from m2 where m2.room = msg2.room and m2.u = current_setting('app.user')::int))", "insert into m2 values (1, 7)", "grant select on m2, msg2 to kyber_hazard_user", "analyze m2, msg2"],
      "select id, body from msg2 where room = 1 order by id desc limit 3",
      ["insert into msg2 values (1, 1, 'a')", "delete from m2 where u = 7", "insert into msg2 values (2, 1, 'b')", "insert into m2 values (1, 7)", "insert into msg2 values (3, 1, 'c')", "update m2 set room = 2 where u = 7", "update m2 set room = 1 where u = 7", "insert into msg2 values (4, 1, 'd')"],
      true,
      { role: "kyber_hazard_user", settings: { "app.user": "7" } },
    ));

  test("a correlated subquery that some rows reach", () =>
    scenario(
      ["create table t3 (item int, w int, primary key (item, w))", "create table i3 (id int primary key, owner int, x int)", "create index on i3 (owner)", "insert into i3 select g, g % 3, g % 2 from generate_series(1, 30) g", "analyze t3, i3"],
      "select i.id, i.x from i3 i where i.owner = 1 and i.x > 0 and exists (select 1 from t3 where t3.item = i.id and t3.w > 0) order by i.id",
      ["insert into t3 values (1, 1)", "insert into t3 values (4, 1)", "update i3 set x = 1 where id = 4", "update t3 set w = 0 where item = 4", "insert into t3 values (7, 5)", "update i3 set x = 0 where id = 7", "update t3 set w = 9 where item = 7", "update i3 set x = 1 where id = 7", "delete from t3 where item = 7"],
      true,
    ));

  // What a probe reads beside the driving table, for a key no run had, is no run's: a partner its filter refused, and a sublink's table under a value no run read, each changed after. Read a row at a time, by an index, so that a run reads only the rows its own driving rows reach.
  const byIndex = { role: "kyber_hazard_user", settings: { enable_hashjoin: "off", enable_mergejoin: "off", enable_seqscan: "off", enable_material: "off" } };
  test("a join partner a probe read and its filter refused, then admitted", () =>
    scenario(
      ["create table jp (id int primary key, active bool not null)", "create table ji (id int primary key, owner int, p int)", "create index on ji (owner)", "insert into jp select g, g % 2 = 0 from generate_series(1, 50000) g", "insert into ji select g, g % 3, g * 2 from generate_series(1, 30) g", "grant select on jp, ji to kyber_hazard_user", "analyze jp, ji"],
      "select i.id, i.p from ji i join jp on jp.id = i.p where i.owner = 1 and jp.active order by i.id",
      ["insert into ji values (100, 1, 40001)", "update jp set active = true where id = 40001", "update jp set active = false where id = 40001", "insert into ji values (101, 1, 49999)", "delete from jp where id = 49999", "insert into jp values (49999, true)"],
      true,
      byIndex,
    ));

  test("a sublink's table under a value no run read, read by a probe, then changed", () =>
    scenario(
      ["create table sn (id int primary key, g int not null, v int not null)", "create table si (id int primary key, owner int, g int)", "create index on si (owner)", "create index on sn (g)", "insert into sn select x, x % 500, x from generate_series(1, 50000) x", "insert into si select x, x % 3, x % 5 from generate_series(1, 30) x", "grant select on sn, si to kyber_hazard_user", "analyze sn, si"],
      "select id, g from si where owner = 1 and exists (select 1 from sn where sn.g = si.g and sn.v > 49990) order by id",
      ["insert into si values (100, 1, 477)", "insert into sn values (60000, 477, 49995)", "update sn set v = 0 where id = 60000", "update si set g = 478 where id = 100", "insert into sn values (60001, 478, 50000)", "delete from sn where id = 60001"],
      true,
      byIndex,
    ));

  // A row on a page no run read: its insertion reaches the page's query by the index, a probe refuses it, and an update that touches no index and stays on its page lets it in.
  test("a row a probe refused on a page no run read, let into a page of three by an update to no indexed column", () =>
    scenario(
      ["create table lp (id int primary key, data jsonb not null, pad text) with (fillfactor = 100, autovacuum_enabled = false)", "insert into lp select g, '{\"on\": true}', repeat('x', 200) from generate_series(1, 2001, 2) g", "analyze lp"],
      "select id from lp where (data->>'on')::bool order by id limit 3",
      ["insert into lp values (2, '{\"on\": false}', 'y')", "update lp set data = '{\"on\": true}' where id = 2", "update lp set data = '{\"on\": false}' where id = 2", "insert into lp values (4, '{\"on\": false}', 'y')", "update lp set data = '{\"on\": true}' where id = 4"],
      true,
    ));

  test("a row that comes to a position a TID scan found empty", async () => {
    await sql.query("create table tq (id int primary key, v text) with (autovacuum_enabled = false)");
    await sql.query("insert into tq select g, 'v' || g from generate_series(1, 2000) g");
    await sql.query("analyze tq");
    // The next rows go to the last page, past its last row: a TID scan of a position there finds nothing to lock.
    const [{ page, row }] = (await sql.query<{ page: number; row: number }>("select (ctid::text::point)[0]::int as page, (ctid::text::point)[1]::int as row from tq order by ctid desc limit 1")) as [{ page: number; row: number }];
    await scenario([], `select id, v from tq where ctid = '(${page},${row + 5})'`, ["insert into tq select g, 'v' || g from generate_series(2001, 2010) g", "update tq set v = 'changed' where id = 2005", "insert into tq values (2011, 'v2011')"], true);
  });

  test("a row the WHERE refused, updated where no index sees it, then updated into the result", () =>
    scenario(
      ["create table hf (id int primary key, owner int not null, n int not null, pad text) with (fillfactor = 50, autovacuum_enabled = false)", "create index on hf (owner)", "insert into hf select g, g % 40, 0, repeat('x', 100) from generate_series(1, 2000) g", "analyze hf"],
      "select id, n from hf where owner = 1 and n >= 2 order by id",
      ["update hf set n = 2 where id = 41", "update hf set n = 1 where id = 1", "update hf set n = 3 where id = 1", "update hf set n = 1 where id = 81", "update hf set n = 0 where id = 81", "update hf set n = 5 where id = 81"],
      true,
    ));

  test("off the delta path: a row the WHERE refused, updated where no index sees it, then updated into the result", () =>
    scenario(
      ["create table hg (id int primary key, owner int not null, n int not null, pad text) with (fillfactor = 50, autovacuum_enabled = false)", "create index on hg (owner)", "insert into hg select g, g % 40, 0, repeat('x', 100) from generate_series(1, 2000) g", "analyze hg"],
      "select id, n from hg where owner = 1 and n >= 2 order by id limit 3 offset 1",
      ["update hg set n = 2 where id = 41", "update hg set n = 2 where id = 121", "update hg set n = 1 where id = 1", "update hg set n = 3 where id = 1", "update hg set n = 1 where id = 81", "update hg set n = 0 where id = 81", "update hg set n = 5 where id = 81"],
      false,
    ));

  // A table read only through an index that found nothing has a WatchLock on the index alone: its write is still one of the tables the run read.
  test("a write to the table an uncorrelated EXISTS found nothing in, with one to the driving table", () =>
    scenario(
      ["create table pa1 (id int primary key, v text)", "create table px1 (k int primary key, note text)", "insert into pa1 select g, 'v' || g from generate_series(1, 50) g", "insert into px1 select g, 'n' from generate_series(1, 2000) g", "analyze pa1, px1"],
      "select id, v from pa1 where exists (select 1 from px1 where k = 4242) order by id",
      [["insert into pa1 values (1001, 'new')", "insert into px1 values (4242, 'flip')"], "delete from px1 where k = 4242", "insert into px1 values (4242, 'again')"],
      false,
    ));

  test("a write to the table a scalar subquery found nothing in, with one to the driving table", () =>
    scenario(
      ["create table pa2 (id int primary key, v text)", "create table px2 (k int primary key, lim int)", "insert into pa2 select g, 'v' || g from generate_series(1, 50) g", "insert into px2 select g, g from generate_series(1, 2000) g", "analyze pa2, px2"],
      "select id, v from pa2 where id < coalesce((select lim from px2 where k = 4242), 10) order by id",
      [["update pa2 set v = 'x' where id = 3", "insert into px2 values (4242, 40)"], "update px2 set lim = 20 where k = 4242", "delete from px2 where k = 4242"],
      false,
    ));

  test("a left join partner no index entry was found for, written with the driving row", () =>
    scenario(
      ["create table pa3 (id int primary key, owner int, ref int)", "create table px3 (k int primary key, name text)", "create index on pa3 (owner)", "insert into pa3 select g, g % 5, 5000 + g from generate_series(1, 50) g", "insert into px3 select g, 'n' || g from generate_series(1, 2000) g", "analyze pa3, px3"],
      "select a.id, x.name from pa3 a left join px3 x on x.k = a.ref where a.owner = 1 order by a.id",
      [["update pa3 set owner = 1 where id = 2", "insert into px3 values (5001, 'one')"], "insert into px3 values (5006, 'six')", "update px3 set name = 'uno' where k = 5001"],
      true,
    ));

  // Its writes came before the run's WatchLocks, which see none of them: on a patched Postgres the commit ring's frame of it, read once it commits, is what reaches the query, on the path as any other commit.
  test("a transaction open across a run, committed after it", async () => {
    await sql.query("create table st1 (id int primary key, owner int not null, v text)");
    await sql.query("create index on st1 (owner)");
    await sql.query("insert into st1 select g, g % 10, 'v' || g from generate_series(1, 2000) g");
    await sql.query("analyze st1");
    const text = "select id, v from st1 where owner = 3 order by id";
    const live = await sql.watch(text, []);
    await live.sync();
    let commit!: () => void;
    const gate = new Promise<void>((resolve) => (commit = resolve));
    let wrote!: () => void;
    const written = new Promise<void>((resolve) => (wrote = resolve));
    const open = sql.transaction(async (tx) => {
      await tx.query("insert into st1 values (5003, 3, 'open')");
      await tx.query("update st1 set v = 'moved' where id = 13");
      await tx.query("update st1 set owner = 4 where id = 23");
      wrote();
      await gate;
    });
    try {
      await written;
      const a = await server();
      // More changes than a turn takes on the path: the query runs, with the transaction in progress.
      await sql.query("update st1 set v = v || '.' where owner = 3 and id not in (13, 23)");
      await live.sync();
      const b = await server();
      assert.ok(b.reruns > a.reruns, "the query ran while the transaction was open");
      await sameAsRun(live.data, sql, text, "the run shows none of it");
      commit();
      await open;
      await live.sync();
      await sameAsRun(live.data, sql, text, "after it commits");
      const c = await server();
      assert.equal(c.reruns, b.reruns, "its commit took the path, not a run");
      for (const write of ["update st1 set v = 'again' where id = 5003", "update st1 set owner = 3 where id = 23", "delete from st1 where id = 13"]) {
        await sql.query(write);
        await live.sync();
        await sameAsRun(live.data, sql, text, `after ${write}`);
      }
      assert.ok((await server()).deltas > b.deltas, "the path took them");
      assert.equal(live.repairCount, 0);
    } finally {
      commit();
      await open.catch(() => {});
      await live.close();
    }
  });

  test("a row written during a run that more than a thousand other transactions outlast", { timeout: 60_000 }, async () => {
    await sql.query("create table lw1 (id int primary key, v int not null)");
    await sql.query("insert into lw1 values (1, 0)");
    await sql.query("create table lw_nap (s float8 not null)");
    await sql.query("insert into lw_nap values (0)");
    // An assignment's expression is no plan the query's are, so the sleep is no part of what the statement reads.
    await sql.query("create function lw_nap() returns int language plpgsql as $$ declare s float8; slept text; begin select n.s into s from lw_nap n; slept := pg_sleep(s)::text; return 0; end $$");
    const text = "select id, v, lw_nap() as n from lw1 order by id";
    const live = await sql.watch(text, []);
    const burn = new Postgres(db, { max: 1, connection: { synchronous_commit: "off" } });
    try {
      // The next run naps for two seconds, which the commit that asks for it sets off.
      await sql.query("update lw_nap set s = 2");
      const running = `select 1 from pg_stat_activity where datname = current_database() and backend_type like 'kyber %' and state = 'active' and query like '%lw_nap()%'`;
      for (const until = Date.now() + 10_000; (await sql.query(running)).length === 0 && Date.now() < until; ) await sleep(10);
      assert.equal((await sql.query(running)).length, 1, "the run is under way");
      // Transactions that end while it runs, more than the worker looks up one by one, and a row its snapshot does not show and its WatchLocks come too late for.
      const [{ x: from }] = (await burn.query<{ x: string }>("select pg_current_xact_id()::text as x")) as [{ x: string }];
      await burn.query("do $$ begin for i in 1..2000 loop perform pg_current_xact_id(); commit; end loop; end $$");
      await sql.transaction(async (tx) => {
        await tx.query("insert into lw1 values (2, 9)");
        await tx.query("update lw_nap set s = 0");
      });
      const [{ x: to }] = (await burn.query<{ x: string }>("select pg_current_xact_id()::text as x")) as [{ x: string }];
      assert.ok(Number(to) - Number(from) > 1024, `${Number(to) - Number(from)} transactions`);
      assert.equal((await sql.query(running)).length, 1, "the run is still under way");
      await live.sync({ timeout: 20_000 });
      await sameAsRun(live.data, sql, text);
      assert.deepEqual(live.data, [{ id: 1, v: 0, n: 0 }, { id: 2, v: 9, n: 0 }]);
      await sql.query("update lw1 set v = 1 where id = 1");
      await live.sync();
      await sameAsRun(live.data, sql, text, "and what follows");
      assert.equal(live.repairCount, 0);
    } finally {
      await burn.end();
      await live.close();
    }
  });

  test("a key given up and taken again in one transaction", () =>
    scenario(
      ["create table i4 (id int primary key, owner int, v text)", "create index on i4 (owner)", "insert into i4 select g, g % 3, 'v' || g from generate_series(1, 30) g", "analyze i4"],
      "select id, v from i4 where owner = 1 order by id",
      [["delete from i4 where id = 1", "insert into i4 values (1, 1, 'again')"], ["delete from i4 where id = 4", "insert into i4 values (4, 2, 'elsewhere')"], ["update i4 set id = 1000 where id = 7", "insert into i4 values (7, 1, 'new seven')"], ["update i4 set owner = 2 where id = 10", "update i4 set owner = 1 where id = 10"]],
      true,
    ));

  test("a built-in that reads a table through an executor of its own, table_to_xml of a regclass column: what it reads reaches the query", async (t) => {
    // A Postgres built without libxml has no XML functions at all.
    if (await admin.query("select '<a/>'::xml").then(() => false, () => true)) return t.skip("this Postgres was built without libxml");
    await scenario(
      ["create table p13 (id int primary key, v text)", "insert into p13 values (1, 'before')", "create table t13 (id int primary key, owner int not null, src regclass, show bool not null default false)", "create index on t13 (owner)", "insert into t13 select g, g % 50, 'p13', false from generate_series(1, 2000) g", "analyze p13, t13"],
      "select id, case when show then table_to_xml(src, false, false, '') end as x from t13 where owner = 1 order by id",
      ["update t13 set show = false where id = 51", "update t13 set show = true where id = 51", "update p13 set v = 'after'", "insert into p13 values (2, 'two')", "update t13 set owner = 1 where id = 2", "update p13 set v = 'again'"],
      true,
    );
  });

  test("a partition whose replica identity does not carry the key, NOTHING or an index of part of it: it runs", async () => {
    await scenario(
      ["create table a14 (id int not null, owner int not null, x int, primary key (id, owner)) partition by list (owner)", "create table a14_a partition of a14 for values in (1, 2)", "create table a14_b partition of a14 for values in (3, 4)", "insert into a14 select g, 1 + g % 4, g % 100 from generate_series(1, 400) g", "alter table a14_b replica identity nothing", "analyze a14"],
      "select id, owner, x from a14 where x < 10 order by x, id, owner",
      ["update a14 set x = 5 where id = 300", "update a14 set id = id + 10000 where id = 303", "update a14 set owner = 3 where id = 301"],
      false,
    );
    await scenario(
      ["create table a15 (id int not null, owner int not null, x int, primary key (id, owner)) partition by list (owner)", "create table a15_a partition of a15 for values in (1, 2)", "create table a15_b partition of a15 for values in (3, 4)", "insert into a15 select g, 1 + g % 4, g % 100 from generate_series(1, 400) g", "create unique index a15_a_id on a15_a (id)", "alter table a15_a replica identity using index a15_a_id", "analyze a15"],
      "select id, owner, x from a15 where x < 10 order by x, id, owner",
      ["update a15 set x = 5 where id = 300", "update a15 set owner = 2 where id = 304"],
      false,
    );
  });

  test("a partition's replica identity set to NOTHING under a live query on the path", () =>
    scenario(
      ["create table a16 (id int not null, owner int not null, x int, primary key (id, owner)) partition by list (owner)", "create table a16_a partition of a16 for values in (1, 2)", "create table a16_b partition of a16 for values in (3, 4)", "insert into a16 select g, 1 + g % 4, g % 100 from generate_series(1, 400) g", "analyze a16"],
      "select id, owner, x from a16 where x < 10 order by x, id, owner",
      // Only a write before the DDL can take the path, which the statement leaves at the DDL (the test above). A batch that meets the setup's catalog changes still on their way through decoding runs its queries instead, for up to four passes: five writes, each a pass of its own.
      ["update a16 set x = 5 where id = 300", "update a16 set x = 6 where id = 300", "update a16 set x = 8 where id = 300", "update a16 set x = 9 where id = 300", "update a16 set x = 4 where id = 300", "alter table a16_b replica identity nothing", "update a16 set id = id + 10000 where id = 303", "update a16 set x = 7 where id = 300", "update a16 set id = id + 10000 where id = 307"],
      true,
    ));

  test("keys swapped under a deferrable key, which no replica identity takes rows by: it runs", () =>
    scenario(
      ["create table i5 (id int primary key deferrable initially immediate, owner int, x int)", "create index on i5 (owner)", "insert into i5 select g, g % 3, g from generate_series(1, 30) g", "analyze i5"],
      "select id, x from i5 where owner = 1 order by id",
      ["update i5 set id = case id when 1 then 4 when 4 then 1 end where id in (1, 4)", ["set constraints all deferred", "update i5 set id = 100 where id = 7", "update i5 set id = 7 where id = 10", "update i5 set id = 10 where id = 100"]],
      false,
    ));

  test("window peers, offsets and a common partition across different clauses", () =>
    scenario(
      ["create table frames(id int primary key, p int, v int)", "alter table frames replica identity full",
       "insert into frames select g, g % 5, g % 3 from generate_series(1, 100) g"],
      `select id, p, rank() over peers as r, dense_rank() over peers as dr,
              lag(v) over w as prev, lead(v) over w as following_v, ntile(4) over w as tile,
              first_value(v) over (w rows between 2 preceding and current row) as first_v,
              sum(v) over (peers range between 1 preceding and 2 following) as ranged,
              count(*) over (peers groups between 1 preceding and 1 following exclude group) as adjacent,
              row_number() over (partition by v, p order by id) as rn
         from frames window peers as (partition by p order by v), w as (partition by p order by v, id)
         order by r, id limit 80`,
      ["insert into frames values (101, 1, -1)", "update frames set p = p + 1 where id between 1 and 4",
       ["delete from frames where id = 101", "update frames set v = 4 where id = 9"],
       "update frames set p = null where id <= 2", "update frames set p = 2 where p is null"],
      true,
    ));

  test("a window's partitions of NULL, under each replica identity: those changes run", async () => {
    for (const identity of ["default", "full"]) {
      const t = `nulls_${identity}`;
      await scenario(
        [`create table ${t}(id int primary key, p int, v int)`, `alter table ${t} replica identity ${identity}`,
         `insert into ${t} select g, nullif(g % 4, 0), g % 3 from generate_series(1, 40) g`],
        `select id, p, v, row_number() over (partition by p order by v, id) as rn, sum(v) over (partition by p) as s from ${t} order by p nulls first, rn`,
        [`update ${t} set v = v + 1 where id = 1`, `update ${t} set p = null where id = 2`, `update ${t} set v = 9 where id = 4`, `update ${t} set p = 3 where id = 4`,
         [`insert into ${t} values (41, null, 1)`, `update ${t} set p = 1 where id = 41`, `delete from ${t} where id = 5`], `update ${t} set p = 2 where id = 41`, `delete from ${t} where p is null`],
        true,
      );
    }
  });

  test("a window whose replica identity is an index of its partition column: the log says each old row's partition", () =>
    scenario(
      ["create table wri(id int primary key, p int not null, v int)", "create unique index wri_p on wri(p, id)", "alter table wri replica identity using index wri_p",
       "insert into wri select g, g % 4, g % 9 from generate_series(1, 60) g"],
      "select id, p, v, ntile(3) over (partition by p order by v, id) as tile, first_value(v) over (partition by p order by v desc, id) as top from wri order by p, v, id",
      ["update wri set v = 100 where id = 1", "update wri set p = 3 where id = 1", ["update wri set p = 0 where id = 2", "update wri set p = 1 where id = 3"],
       "delete from wri where id = 4", "update wri set id = 400 where id = 5", "update wri set p = p + 1 where id % 7 = 0"],
      true,
    ));

  test("a window under row-level security, as each of two users", async () => {
    for (const user of ["0", "1"]) {
      const t = `wsec_${user}`;
      await scenario([`create table ${t}(id int primary key, team int not null, owner int not null, score int)`, `alter table ${t} enable row level security`,
        `create policy mine on ${t} using (owner = current_setting('app.user')::int)`, `grant select on ${t} to kyber_hazard_user`,
        `insert into ${t} select g, g % 5, g % 2, g % 7 from generate_series(1, 60) g`, `create index on ${t}(team)`],
        `select id, team, score, rank() over (partition by team order by score desc) as r from ${t} order by team, r, id`,
        [`update ${t} set score = 50 where id = 3`, `update ${t} set owner = 1 - owner where id in (4, 5)`, `update ${t} set team = 4 where id = 6`,
         `insert into ${t} values (61, 1, 0, 3), (62, 1, 1, 3)`, `update ${t} set owner = 1 - owner, team = 2 where id = 61`, `delete from ${t} where id in (7, 62)`],
        true, { role: "kyber_hazard_user", settings: { "app.user": user } });
    }
  });

  test("a window over a partitioned table, a row moving between its partitions and its window's", () =>
    scenario(
      ["create table wparts(id int primary key, p int not null, v int) partition by range (id)", "create table wparts_1 partition of wparts for values from (0) to (50)",
       "create table wparts_2 partition of wparts for values from (50) to (1000)", "alter table wparts_1 replica identity full", "alter table wparts_2 replica identity full",
       "insert into wparts select g, g % 3, g from generate_series(1, 90) g", "create index on wparts(p)"],
      "select id, p, v, lead(v) over (partition by p order by v, id) as next, count(*) over (partition by p) as n from wparts order by p, v, id",
      ["update wparts set v = -v where id = 10", "update wparts set id = 160, p = 1 where id = 10", "update wparts set id = 10, p = 0 where id = 160",
       ["delete from wparts where id between 20 and 25", "insert into wparts values (21, 2, 0)"], "update wparts set p = (p + 1) % 3 where id % 10 = 0"],
      true,
    ));

  test("the first rows of each partition by rank, ties among them, through a view", () =>
    scenario(
      ["create table wtop(id int primary key, p int not null, score int not null)", "alter table wtop replica identity full", "create index on wtop(p)",
       "insert into wtop select g, g % 4, g % 5 from generate_series(1, 80) g",
       "create view wtop_v as select id, p, score, rank() over (partition by p order by score desc) as r from wtop"],
      "select id, p, score, r from wtop_v where r <= 2 order by p, r, id",
      ["update wtop set score = 9 where id = 1", "update wtop set score = 9 where id = 5", "update wtop set score = 0 where id = 1",
       "update wtop set p = 1 where id = 5", "delete from wtop where score = 4 and p = 2", "insert into wtop values (81, 2, 4), (82, 2, 4)"],
      true,
    ));

  test("a window's rows past the statement's LIMIT: a change brings one into it, or takes one out", () =>
    scenario(
      ["create table wlim(id int primary key, p int not null, v int not null)", "alter table wlim replica identity full", "create index on wlim(p)",
       "insert into wlim select g, g % 6, g from generate_series(1, 120) g"],
      "select id, p, sum(v) over (partition by p) as total, rank() over (partition by p order by v desc) as r from wlim order by total desc, r, id limit 25",
      ["update wlim set v = 1000 where id = 7", "update wlim set v = 0 where id = 7", "update wlim set p = 5 where id between 1 and 30",
       "delete from wlim where p = 5", ["insert into wlim values (121, 0, 5000)", "update wlim set v = v + 1 where p = 1"]],
      true,
    ));

  test("a window's changes in savepoints, some rolled back", () =>
    scenario(
      ["create table wsave(id int primary key, p int not null, v int)", "insert into wsave select g, g % 3, g from generate_series(1, 30) g", "create index on wsave(p)"],
      "select id, p, v, dense_rank() over (partition by p order by v) as r, count(*) over (partition by p) as n from wsave order by p, r, id",
      [["savepoint a", "update wsave set p = 2 where id = 1", "rollback to savepoint a", "update wsave set v = 99 where id = 1"],
       ["insert into wsave values (31, 1, 1)", "savepoint b", "update wsave set p = 0 where id = 31", "release savepoint b", "savepoint c", "delete from wsave where id = 2", "rollback to c"],
       ["savepoint d", "delete from wsave where p = 0", "rollback to d", "update wsave set p = 1 where id = 3"]],
      true,
    ));

  test("a window over a TOASTed column, and a composite identity the worker remembers rows by", () =>
    scenario(
      ["create table wtoast(a int, b int, p text not null, body text, primary key (b, a))", "alter table wtoast alter body set storage external", "create index on wtoast(p)",
       "insert into wtoast select g, g % 2, 'p' || (g % 3), repeat('x', 3000 + g) from generate_series(1, 30) g"],
      "select a, b, p, length(body) as len, max(body) over (partition by p) = body as longest, rank() over (partition by p order by length(body) desc) as r from wtoast order by p, r, a, b",
      ["update wtoast set p = 'p9' where a = 1", "update wtoast set body = repeat('y', 9000) where a = 2", "update wtoast set p = 'p1' where a = 2",
       "update wtoast set a = 100 where a = 3", "update wtoast set p = 'p0' where a = 100", "delete from wtoast where p = 'p9'"],
      true,
    ));

  test("a window whose peers a unique index told apart, once that index is gone: it leaves the path", async () => {
    for (const s of ["create table wgone(id int not null, p int not null, v int)", "create unique index wgone_id on wgone(id)", "alter table wgone replica identity full",
      "insert into wgone select g, g % 3, g % 4 from generate_series(1, 30) g", "create index on wgone(p)"]) await sql.query(s);
    const text = "select id, p, v, row_number() over (partition by p order by v, id) as rn from wgone order by p, rn, id";
    const live = await sql.watch(text, []);
    const check = async (write: string) => {
      await sql.query(write);
      await live.sync();
      await sameAsRun(live.data, sql, text, `after ${write}`);
    };
    await live.sync();
    let a = await server();
    let b = a;
    // A batch that meets the DDL still on its way through decoding runs its queries instead, for up to four passes: the path takes one of the next writes.
    for (let v = 9; v < 14 && b.deltas <= a.deltas; v++) {
      await check(`update wgone set v = ${v} where id = 1`);
      b = await server();
    }
    assert.ok(b.deltas > a.deltas, "the path took it while the index was there");
    await check("drop index wgone_id");
    a = await server();
    for (const write of ["update wgone set v = 8 where id = 2", "insert into wgone values (2, 2, 8), (3, 2, 8)", "update wgone set v = 7 where id = 4", "delete from wgone where id = 2 and v = 8"]) await check(write);
    b = await server();
    assert.equal(b.probes, a.probes, "the statement stays on runs");
    assert.equal(live.repairCount, 0);
    await live.close();
  });

  test("a window whose peers a unique column tells apart, NOT NULL but NOT VALID: it runs until the constraint is validated", async (t) => {
    const [{ version }] = (await sql.query<{ version: number }>("select current_setting('server_version_num')::int as version")) as [{ version: number }];
    if (version < 180000) return t.skip("needs server_version_num 180000");
    // From Postgres 18 a NOT NULL added NOT VALID marks the column as holding no NULL over rows nobody checked, and a unique index holds any number of NULLs, each a peer of the others.
    for (const s of ["create table wnv(id int primary key, p int not null, o int, v int)", "create unique index wnv_o on wnv(o)", "alter table wnv replica identity full",
      "insert into wnv select g, g % 3, g, g % 4 from generate_series(1, 30) g", "create index on wnv(p)", "alter table wnv add constraint wnv_o_set not null o not valid"]) await sql.query(s);
    const text = "select id, p, row_number() over (partition by p order by o) as rn from wnv order by p, rn, id";
    const live = await sql.watch(text, []);
    let v = 10;
    const write = async () => {
      await sql.query(`update wnv set v = ${v++} where id = 1`);
      await live.sync();
      await sameAsRun(live.data, sql, text);
    };
    await live.sync();
    let a = await server();
    for (let i = 0; i < 3; i++) await write();
    let b = await server();
    assert.equal(b.probes, a.probes, "the statement stays on runs while the NOT NULL is not valid");
    await sql.query("alter table wnv validate constraint wnv_o_set");
    // The plan cache analyzes the statement anew once the catalog changes, and classifies it by the catalog as it is then.
    a = await server();
    for (let i = 0; i < 5 && b.deltas <= a.deltas; i++) {
      await write();
      b = await server();
    }
    assert.ok(b.deltas > a.deltas, "the path takes it once the constraint is validated");
    assert.equal(live.repairCount, 0);
    await live.close();
  });

  test("a window partitioned by text under a collation that is not deterministic stays on runs", async (t) => {
    // Only ICU makes a collation that is not deterministic, and a Postgres built without it refuses one (0A000).
    const made = await sql.query("create collation if not exists wci (provider = icu, locale = 'und-u-ks-level2', deterministic = false)").then(() => true, (e: { code?: string }) => {
      if (e.code === "0A000") return false;
      throw e;
    });
    if (!made) return t.skip("this Postgres was built without ICU");
    await scenario(["create table wcoll(id int primary key, p text collate wci not null, v int)", "insert into wcoll values (1, 'a', 1), (2, 'A', 2), (3, 'b', 3)"],
      "select id, p, count(*) over (partition by p) as n from wcoll order by id", ["update wcoll set p = 'B' where id = 1", "insert into wcoll values (4, 'b', 4)"], false);
  });

  test("a window over joined rows changes with either table", () =>
    scenario(
      ["create table wleft(id int primary key, p int not null)", "alter table wleft replica identity full",
       "create table wright(id int primary key, parent int)", "insert into wleft values (1,1),(2,1),(3,2)",
       "insert into wright values (1,1),(2,1),(3,2)"],
      `select l.id, r.id as rid, l.p, row_number() over (partition by l.p order by l.id, r.id) as rn
         from wleft l left join wright r on l.id = r.parent order by l.p, rn`,
      ["insert into wleft values (4, 2)", "update wright set parent = 3 where id = 1", "update wleft set p = 2 where id = 1"],
      false,
    ));

  test("a rank and a partition's sum over joined rows: the driving table's partitions are probed, the other table's changes run", async () => {
    for (const s of ["create table wjl(id int primary key, p int not null, v int)", "alter table wjl replica identity full",
                     "create table wjr(id int primary key, parent int, w int)", "create index on wjr (parent)",
                     "insert into wjl select g, g % 4, g % 3 from generate_series(1, 24) g",
                     "insert into wjr select g, 1 + g % 24, g from generate_series(1, 40) g", "analyze wjl, wjr"]) await sql.query(s);
    for (const [join, n] of [["join", 100], ["left join", 200]] as const) {
      await scenario([],
        `select l.id, r.id as rid, l.p, rank() over (partition by l.p order by l.v) as rk, sum(r.w) over (partition by l.p) as s
           from wjl l ${join} wjr r on r.parent = l.id order by l.id, rid nulls first`,
        ["update wjl set v = v + 5 where id = 3", "update wjl set p = p + 1 where id = 6", `insert into wjl values (${n}, 2, 1)`,
         `insert into wjr values (${n}, ${n}, 7)`, "update wjr set w = w + 1 where parent = 5", `insert into wjl values (${n + 1}, 3, 0)`,
         ["update wjl set p = (p + 1) % 4 where id = 7", "update wjl set v = v + 1 where id = 8"], `delete from wjl where id = ${n}`, `delete from wjr where parent = ${n === 100 ? 2 : 9}`],
        true);
    }
  });

  test("windows without a shared byte-equal column stay on runs", async () => {
    const setup = ["create table unshared(id int primary key, p int, v numeric)", "alter table unshared replica identity full",
                   "insert into unshared values (1,1,1.0),(2,1,1.00),(3,2,2)"];
    for (const s of setup) await sql.query(s);
    for (const expr of [
      "sum(v) over (partition by p), count(*) over (partition by id)",
      "sum(v) over (partition by p), count(*) over ()",
      "count(*) over (partition by v)",
      "count(*) over (partition by p % 2)",
    ]) {
      await scenario([], `select id, p, v, ${expr} from unshared order by id`,
        ["update unshared set p = p + 1, v = v + 1 where id = 1"], false);
    }
  });

  test("a window partitioned by a numeric of a declared scale: each value held in one form, so its partitions are probed", () =>
    scenario(
      ["create table wscale(id int primary key, p numeric(12, 2) not null, v int)", "alter table wscale replica identity full",
       "insert into wscale select g, (g % 4) / 2.0, g from generate_series(1, 40) g"],
      "select id, p, sum(v) over (partition by p) as s, rank() over (partition by p order by v) as r from wscale order by id",
      ["update wscale set v = v + 100 where id = 3", "update wscale set p = 1.5 where id = 4", "insert into wscale values (41, 1.50, 7)", "update wscale set p = 0.5 where id = 41", "delete from wscale where id = 5"],
      true,
    ));

  test("a window under a join", () =>
    scenario(
      ["create table o6 (id int primary key, rank int)", "create table i6 (id int primary key, org int, n int)", "create index on i6 (org)", "insert into o6 select g, g from generate_series(1, 5) g", "insert into i6 select g, 1 + g % 5, g from generate_series(1, 40) g", "analyze o6, i6"],
      "select i.id, o.rank, i.n from i6 i join o6 o on o.id = i.org order by i.n desc, i.id limit 3",
      ["update i6 set n = 1000 where id = 1", "update i6 set n = 0 where id = 1", "insert into i6 values (100, 1, 500)", "delete from i6 where id = 100", "update o6 set rank = 99 where id = 1", "update i6 set n = 40 where id = 2", "update i6 set org = 9 where id = 40", "update i6 set org = 2 where id = 40"],
      true,
    ));

  test("rows that tie on the first sort column", () =>
    scenario(
      ["create table i7 (id int primary key, owner int, n int)", "create index on i7 (owner)", "insert into i7 select g, 1, g from generate_series(1, 10) g", "analyze i7"],
      "select id, n from i7 where owner = 1 order by n, id",
      ["update i7 set n = 5 where id = 1", "update i7 set n = 5 where id = 2", "update i7 set n = 100 where id = 5"],
      true,
    ));

  test("an order that ties once a change comes: the change runs, and the plan says which row is first", () =>
    scenario(
      ["create table i12 (id int primary key, owner int, n int)", "create index on i12 (owner)", "insert into i12 select g, 1, g * 10 from generate_series(1, 10) g", "analyze i12"],
      "select id, n from i12 where owner = 1 order by n",
      ["update i12 set n = 35 where id = 1", "update i12 set n = 50 where id = 2", "update i12 set n = 50 where id = 9", "insert into i12 values (11, 1, 70)", "update i12 set n = 1000 where id = 5"],
      true,
    ));

  test("a sort value that moves while its row prints the same: at extra_float_digits 0, 0.3 and 0.30000000000000004 print alike", async () => {
    // A client's own connection setting, over the digits the class pins for its decoders: its live queries take it, as its sessions do.
    const lossy = new Postgres(db, { max: 2, connection: { extra_float_digits: "0" } });
    await sql.query("do $$ begin if not exists (select from pg_roles where rolname = 'kyber_hazard_floats') then create role kyber_hazard_floats nologin; end if; end $$");
    for (const q of ["create table f18 (id int primary key, owner int not null, x float8)", "create index on f18 (owner)", "insert into f18 values (100001, 1, 0.3), (100002, 1, 0.3), (100003, 2, 0.3)", "insert into f18 select g, 3, 1 from generate_series(1, 2000) g", "analyze f18", "grant select on f18 to kyber_hazard_floats"]) await sql.query(q);
    const text = "select id, x from f18 where owner = 1 and x < 1 order by x";
    const fresh = () => lossy.transaction(async (tx) => {
      await tx.query("set local role kyber_hazard_floats");
      return await tx.query(text);
    });
    try {
      const live = await lossy.as({ role: "kyber_hazard_floats" }).watch(text, []);
      await live.sync();
      const a = await server();
      for (const write of ["update f18 set x = 0.30000000000000004 where id = 100002", "update f18 set x = 0.3000000000000001 where id = 100001", "update f18 set x = 0.30000000000000004 where id = 100002", "update f18 set x = 0.3 where id = 100001"]) {
        await sql.query(write);
        await live.sync();
        assert.deepEqual(live.data, await fresh(), `after ${write}`);
      }
      assert.deepEqual(live.data.map((r) => r.x), [0.3, 0.3], "read at the client's digits");
      assert.ok((await server()).deltas > a.deltas, "the path took some of them");
      await live.close();
    } finally {
      await lossy.end();
    }
  });

  test("a sort value that moves while its row prints the same: two overloads of one name as regproc", () =>
    scenario(
      ["create function f19(int) returns int language sql immutable as 'select 1'", "create function f19(text) returns int language sql immutable as 'select 2'", "create table r19 (id int primary key, owner int not null, fn regproc)", "create index on r19 (owner)", "insert into r19 select g, g % 50, (select min(oid) from pg_proc where proname = 'f19') from generate_series(1, 2000) g", "update r19 set fn = (select max(oid) from pg_proc where proname = 'f19') where id = 50", "analyze r19"],
      "select id, fn from r19 where owner = 0 order by fn, id",
      ["update r19 set fn = (select max(oid) from pg_proc where proname = 'f19') where id = 100", "update r19 set fn = (select min(oid) from pg_proc where proname = 'f19') where id = 50", "update r19 set fn = (select max(oid) from pg_proc where proname = 'f19') where id = 150"],
      true,
    ));

  test("one row by a unique column, with no order: it runs", () =>
    scenario(
      ["create table i8 (id int primary key, email text unique, v text)", "insert into i8 select g, 'e' || g, 'v' from generate_series(1, 30) g", "analyze i8"],
      "select id, v from i8 where email = 'e7'",
      ["update i8 set v = 'w' where id = 7", "update i8 set email = 'gone' where id = 7", "update i8 set email = 'e7' where id = 8", "delete from i8 where id = 8", "insert into i8 values (1000, 'e7', 'new')"],
      false,
    ));

  test("a stable function that reads the driving table: it runs", () =>
    scenario(
      ["create table i9 (id int primary key, owner int, n int)", "create index on i9 (owner)", "insert into i9 select g, g % 3, g from generate_series(1, 30) g", "create function i9_sum(o int) returns bigint language plpgsql stable as 'begin return (select sum(n) from i9 where owner = o); end'", "analyze i9"],
      "select id, i9_sum(owner) as s from i9 where owner = 1 order by id",
      ["update i9 set n = 100 where id = 1", "update i9 set n = 200 where id = 4"],
      false,
    ));

  test("a self join: it runs", () =>
    scenario(
      ["create table i10 (id int primary key, parent int, owner int, v text)", "create index on i10 (owner)", "insert into i10 select g, g - 1, g % 3, 'v' from generate_series(1, 30) g", "analyze i10"],
      "select a.id, b.v from i10 a left join i10 b on b.id = a.parent where a.owner = 1 order by a.id",
      ["update i10 set v = 'w' where id = 3", "update i10 set parent = 5 where id = 1"],
      false,
    ));

  test("a row a policy takes away and gives back", () =>
    scenario(
      ["create table n11 (id int primary key, owner int, v text)", "create index on n11 (owner)", "alter table n11 enable row level security", "create policy p11 on n11 using (owner = current_setting('app.user')::int)", "grant select on n11 to kyber_hazard_user", "insert into n11 select g, g % 3, 'v' from generate_series(1, 30) g", "analyze n11"],
      "select id, v from n11 order by id",
      ["update n11 set v = 'w' where id = 1", "update n11 set owner = 2 where id = 1", "update n11 set owner = 1 where id = 1", "insert into n11 values (100, 1, 'n')", "delete from n11 where id = 100", "update n11 set owner = 1 where id = 3"],
      true,
      { role: "kyber_hazard_user", settings: { "app.user": "1" } },
    ));

  // The fuzz makes and drops a database of its own on the same server.
  for (const seed of [1, 2]) {
    test(`the probe fuzz, seed ${seed}`, { timeout: 600_000 }, () => {
      const script = fileURLToPath(new URL("../bench/probe-fuzz.ts", import.meta.url));
      const out = execFileSync(process.execPath, [script, String(seed), "4"], { env: { ...process.env, FUZZ_PG: url! }, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
      assert.match(out, / bad 0;/);
    });
  }
});
