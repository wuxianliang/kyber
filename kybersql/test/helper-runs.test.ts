// kyber.rerun_helpers: a live query's expensive runs go to processes beside the worker, at the worker's snapshot, and the
// worker registers and delivers what comes back. That no other query waits for such a run, that commits decoded while it ran
// reach its query, that its result is the one a run here gives, and that whatever ends a helper costs a run and nothing else.
// A database of its own, whose settings are the worker's and whose counters these tests read.
import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { LiveError } from "../src/index.ts";
import { Postgres } from "./reference/index.ts";
import { dropWithWorker, faultsTest, later, liveSkip, onRing, randomFrom, restartWorker, sameAsRun, sleep } from "./helpers.ts";

const url = process.env.KYBER_TEST_PG;
const skip = await liveSkip(url);

type Server = { worker: number; reruns: number; deltas: number; delta_checks: number; delta_mismatches: number; off_path_statements: number; helpers: number; helper_runs: number; helper_drops: number; helper_checks: number };

describe("runs in helper processes", { skip }, () => {
  const name = "kyber_test_helpers";
  const db = url ? Object.assign(new URL(url), { pathname: `/${name}` }).href : "";
  const admin = new Postgres(url!, { max: 2 });
  const sql = new Postgres(db, { max: 8 });
  const server = async () => JSON.parse(((await sql.query<{ s: string }>("select kyber.server() as s")) as [{ s: string }])[0].s) as Server;
  /** The helpers making a run of a statement that holds `like`. */
  const running = async (like: string) =>
    (await admin.query<{ pid: number }>("select pid from pg_stat_activity where datname = $1 and backend_type = 'kyber helper' and state = 'active' and query like $2", [name, `%${like}%`])).map((r) => r.pid);
  const until = async (what: string, ok: () => Promise<boolean>, ms = 20_000) => {
    for (const deadline = Date.now() + ms; !(await ok()); await sleep(10)) assert.ok(Date.now() < deadline, what);
  };
  const set = async (settings: Record<string, string | number>) => {
    for (const [k, v] of Object.entries(settings)) await admin.query(`alter database ${name} set ${k} = '${v}'`);
    await restartWorker(admin, name);
  };
  const reset = async (...settings: string[]) => {
    for (const k of settings) await admin.query(`alter database ${name} reset ${k}`);
    await restartWorker(admin, name);
  };
  const drop = async () => {
    await admin.query(`select pg_terminate_backend(pid) from pg_stat_activity where datname = '${name}' and backend_type = 'kyber worker'`);
    for (let i = 0; i < 100 && (await admin.query(`select 1 from pg_replication_slots where database = '${name}' and active`)).length > 0; i++) await sleep(50);
    await dropWithWorker(admin, name);
  };
  /** The commit ring's worker makes every run itself. */
  let ring = false;

  before(async () => {
    await drop();
    await admin.query(`create database ${name} template template0`);
    await sql.query("create extension kyber");
    ring = await onRing(sql);
    await admin.query(`alter database ${name} set kyber.rerun_helpers = 2`);
    await admin.query(`alter database ${name} set kyber.rerun_max_share = 100`);
    await admin.query(`alter database ${name} set kyber.delta_scrub_share = 0`);
    await admin.query(`do $$ begin if not exists (select from pg_roles where rolname = 'kyber_helpers_reader') then create role kyber_helpers_reader; end if; end $$`);
    for (const statement of [
      // Takes its time and still gives a result: a PL/pgSQL expression is no plan of the query's.
      "create function busy(seconds float8) returns int language plpgsql as $$ declare slept text; begin slept := pg_sleep(seconds)::text; return 1; end $$",
      "create table quick (id int primary key, v int not null)",
      "insert into quick select g, 0 from generate_series(1, 20) g",
      "create table slow (id int primary key, owner int not null, v int not null) with (autovacuum_enabled = false)",
      "insert into slow select g, g % 5, 0 from generate_series(1, 50) g",
      "create table nap (s float8 not null)",
      "insert into nap values (0)",
      // As long as `nap` says as it runs, read by a function of its own, so that a write to it reaches the query.
      "create function napping() returns int language plpgsql as $$ declare s float8; slept text; begin select n.s into s from nap n; slept := pg_sleep(s)::text; return 0; end $$",
      "grant usage on schema public to kyber_helpers_reader",
      "grant select on quick, slow, nap to kyber_helpers_reader",
    ])
      await sql.query(statement);
  });
  after(async () => {
    try {
      await sql.end();
      await drop();
    } finally {
      await admin.end();
    }
  });

  test("while one live query runs for a second and a half, a commit reaches another in its own time", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    const slow = await sql.watch("select (select napping()) as n, id, v from slow where owner = 1 order by id", []);
    const quick = await sql.watch<{ v: number }>("select v from quick where id = 1", []);
    try {
      const before = await server();
      await sql.query("update nap set s = 1.5");
      await until("a helper runs it", async () => (await running("napping()")).length === 1);
      for (let i = 1; i <= 5; i++) {
        const began = performance.now();
        await sql.query("update quick set v = $1 where id = 1", [i]);
        await quick.sync();
        assert.ok(performance.now() - began < 500, `${performance.now() - began} ms beside a run of 1,500`);
        assert.deepEqual(quick.data, [{ v: i }]);
      }
      assert.equal((await running("napping()")).length, 1, "the run goes on");
      await slow.sync();
      // A result goes out before the worker publishes its counts.
      await until("counted as a helper's", async () => (await server()).helper_runs > before.helper_runs);
      assert.equal((await server()).worker, before.worker);
    } finally {
      await sql.query("update nap set s = 0");
      await slow.close();
      await quick.close();
    }
  });

  test("a commit decoded while a helper runs a query reaches it where it wrote a row the query reads, and costs no run where it did not", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    const text = "select (select napping()) as n, id, v from slow where owner = 2 order by id";
    const live = await sql.watch(text, []);
    try {
      await sql.query("update nap set s = 0.6");
      await until("a helper runs it", async () => (await running("napping()")).length === 1);
      // Rows of another owner, and of a table it does not read.
      for (let i = 0; i < 20; i++) await sql.query("update slow set v = v + 1 where owner = 3");
      await sql.query("update quick set v = v + 1");
      const during = await server();
      assert.equal((await running("napping()")).length, 1, "the run goes on");
      await live.sync();
      await sleep(100);
      const after = await server();
      assert.equal(after.reruns - during.reruns, 1, "the one run");
      assert.equal(after.helper_drops, during.helper_drops);

      await sql.query("update nap set s = 0.5");
      await until("a helper runs it", async () => (await running("napping()")).length === 1);
      await sql.query("update slow set v = 100 where id = 2");
      await sql.query("insert into slow values (1002, 2, 7)");
      await sql.query("delete from slow where id = 7");
      assert.equal((await running("napping()")).length, 1, "the run goes on");
      await live.sync();
      await sql.query("update nap set s = 0");
      await live.sync();
      await sameAsRun(live.data, sql, text);
      assert.equal(live.repairCount, 0);
    } finally {
      await sql.query("update nap set s = 0");
      await live.close();
    }
  });

  test("a query whose first run a helper made takes its next changes on the delta path, those decoded during that run among them", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    // Every run goes to a helper, and this one takes long enough for commits to meet it.
    await set({ "kyber.rerun_helper_ms": 0, "kyber.delta_check_seconds": 600 });
    try {
      const text = "select s.id, s.v, (select sum(q.v)::int from quick q, quick r, quick u, quick w where q.id > s.id) as total from slow s where s.owner = 4 order by s.id";
      const opening = sql.watch<{ id: number; v: number }>(text, [], { key: (r) => r.id });
      // A batch decoding has not caught up with makes its runs itself, so the writes wait for the helper to have this one.
      await until("a helper makes its first run", async () => (await running("quick u")).length === 1 || (await server()).helper_runs > 0);
      for (let i = 0; i < 30; i++) await sql.query("update slow set v = v + 1 where id in (4, 9)");
      const live = await opening;
      try {
        await live.sync();
        await sameAsRun(live.data, sql, text);
        const before = await server();
        for (let i = 0; i < 10; i++) await sql.query("update slow set v = v + 1 where id = 14");
        await live.sync();
        await sleep(100);
        const after = await server();
        await sameAsRun(live.data, sql, text);
        assert.ok(after.helper_runs > 0, "a helper made its first run");
        assert.ok(after.deltas > before.deltas, "the path took its changes");
        assert.equal(after.reruns, before.reruns, "and it ran no more");
      } finally {
        await live.close();
      }
    } finally {
      await reset("kyber.rerun_helper_ms", "kyber.delta_check_seconds");
    }
  });

  test("one client's slow first results are made as many at once as there are helpers, beside those it has not read yet", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    await sql.query("update nap set s = 0.4");
    const together = new Set<string>();
    let done = false;
    try {
      const all = Promise.all(Array.from({ length: 8 }, (_, i) => sql.watch(`select (select napping()) as n, ${i} as i, count(*) from slow`, [])));
      const watching = (async () => {
        for (; !done; await sleep(10)) {
          const now = (await admin.query<{ query: string }>("select query from pg_stat_activity where datname = $1 and backend_type = 'kyber helper' and state = 'active' and query like '%napping()%'", [name])).map((r) => r.query);
          if (now.length > 1) for (const query of now) together.add(query);
        }
      })();
      const lives = await all;
      done = true;
      await watching;
      for (const live of lives) await live.close();
      // The first two start before either has a result. Those after them start beside a result the client may not have read.
      assert.ok(together.size > 4, `${together.size} of 8 ran beside another`);
    } finally {
      done = true;
      await sql.query("update nap set s = 0");
    }
  });

  test("a run in a helper is the query's role's and its settings', as its worker's is", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    await sql.query("create table owned (id int primary key, owner text not null, v int not null)");
    await sql.query("insert into owned select g, case g % 2 when 0 then 'even' else 'odd' end, g from generate_series(1, 40) g");
    await sql.query("alter table owned enable row level security");
    await sql.query("create policy mine on owned using (owner = current_setting('app.who', true))");
    await sql.query("grant select on owned to kyber_helpers_reader");
    const text = "select busy(0.05) as b, id, v, current_user::text as me from owned order by id";
    const who = ["even", "odd"] as const;
    const as = who.map((w) => sql.as({ role: "kyber_helpers_reader", settings: { "app.who": w } }));
    const lives = await Promise.all(as.map((c) => c.watch<{ id: number; me: string }>(text, [])));
    try {
      await sleep(100);
      const before = await server();
      for (let i = 0; i < 3; i++) {
        await sql.query("update owned set v = v + 1");
        await Promise.all(lives.map((l) => l.sync()));
      }
      for (const [i, live] of lives.entries()) {
        assert.equal(live.data.length, 20);
        assert.ok(live.data.every((r) => r.me === "kyber_helpers_reader" && (r.id % 2 === 0) === (who[i] === "even")));
      }
      await until("a helper ran it", async () => (await server()).helper_runs > before.helper_runs);
    } finally {
      await Promise.all(lives.map((l) => l.close()));
    }
  });

  test("pg_cancel_backend on a helper ends the live query it runs, and no other", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    const quick = await sql.watch<{ v: number }>("select v from quick where id = 2", []);
    const opening = later(sql.watch("select busy(30) as b, id from quick where id = 3", []));
    const { worker } = await server();
    let pid: number | undefined;
    await until("a helper runs it", async () => (pid = (await running("busy(30)"))[0]) !== undefined);
    await admin.query("select pg_cancel_backend($1)", [pid]);
    await assert.rejects(opening, (e) => e instanceof LiveError && e.code === "57014");
    await sql.query("update quick set v = v + 1 where id = 2");
    await quick.sync();
    assert.equal((await server()).worker, worker);
    await quick.close();
  });

  test("a helper terminated at work costs its query a run in the worker: the worker and every other live query go on", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    const text = "select busy(0.8) as b, id, v from quick where id < 5 order by id";
    const quick = await sql.watch("select v from quick where id = 2", []);
    const opening = sql.watch(text, []);
    const { worker } = await server();
    let pid: number | undefined;
    await until("a helper runs it", async () => (pid = (await running("busy(0.8)"))[0]) !== undefined);
    await admin.query("select pg_terminate_backend($1)", [pid]);
    const live = await opening;
    await live.sync();
    await sameAsRun(live.data, sql, text);
    assert.equal((await server()).worker, worker);
    assert.equal(live.repairCount, 0);
    await live.close();
    await quick.close();
  });

  test("a worker that ends leaves no helper: the next one's queries run, in helpers of its own", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    const texts = [1, 2, 3, 4].map((i) => `select busy(0.4) as b, id, v from quick where id = ${i + 5}`);
    const lives = await Promise.all(texts.map((text) => sql.watch(text, [])));
    try {
      await sql.query("update quick set v = v + 1");
      await until("helpers run them", async () => (await running("busy(0.4)")).length === 2);
      const old = await running("busy(0.4)");
      const { worker } = await server();
      await admin.query("select pg_terminate_backend($1)", [worker]);
      await until("the old helpers end", async () => (await admin.query("select 1 from pg_stat_activity where pid = any($1::int4[])", [old])).length === 0);
      await sql.query("update quick set v = v + 1");
      await Promise.all(lives.map((l) => l.sync({ timeout: 30_000 })));
      for (const [i, live] of lives.entries()) await sameAsRun(live.data, sql, texts[i]!);
      assert.notEqual((await server()).worker, worker);
      await until("in helpers", async () => (await server()).helper_runs > 0);
    } finally {
      await Promise.all(lives.map((l) => l.close()));
    }
  });

  test("a live query closed while a helper runs it stops the run", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    const live = await sql.watch("select napping() as n, id from quick where id = 9", []);
    try {
      await sql.query("update nap set s = 20");
      await until("a helper runs it", async () => (await running("napping()")).length === 1);
      await live.close();
      await until("and stops", async () => (await running("napping()")).length === 0, 5_000);
    } finally {
      await sql.query("update nap set s = 0");
    }
  });

  test("a function replaced while a helper runs it: the result comes from its new body", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    const body = (n: number) => `create or replace function says() returns int language plpgsql as $$ declare s float8; slept text; begin select n.s into s from nap n; slept := pg_sleep(s)::text; return ${n}; end $$`;
    await sql.query(body(1));
    const live = await sql.watch<{ says: number }>("select says() as says, id from quick where id = 10", []);
    try {
      await sql.query("update nap set s = 0.7");
      await until("a helper runs it", async () => (await running("says()")).length === 1);
      await sql.query(body(2));
      assert.equal((await running("says()")).length, 1, "the run goes on");
      await live.sync();
      assert.equal(live.data[0]!.says, 2);
    } finally {
      await sql.query("update nap set s = 0");
      await live.close();
    }
  });

  test("a table altered more often than a query takes to run: its live query still catches up", { timeout: 60_000 }, async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    const text = "select s.id, s.v, busy(0.15) as n from slow s where s.id = 3";
    const live = await sql.watch<{ id: number; v: number; n: number }>(text, []);
    let altering = true;
    // Each alters and reverts in two commits, which every plan and read set of the table's is thrown away for.
    const churn = (async () => {
      for (let i = 0; altering; i++, await sleep(20)) await sql.query(`alter table slow set (fillfactor = ${90 + (i % 10)})`);
    })();
    try {
      const before = await server();
      for (let i = 1; i <= 3; i++) {
        await sql.query("update slow set v = $1 where id = 3", [1000 + i]);
        await until(`state ${i}`, async () => live.data[0]?.v === 1000 + i, 10_000);
      }
      await until("results of a helper's went unused", async () => (await server()).helper_drops > before.helper_drops);
    } finally {
      altering = false;
      await churn;
      await live.close();
      await sql.query("alter table slow reset (fillfactor)");
    }
  });

  test("a function that catches a cancel never meets the one that hands its run to a helper", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    await sql.query(`create function stubborn(seconds float8) returns text language plpgsql as $$
      declare slept text;
      begin
        slept := pg_sleep(seconds)::text;
        return 'slept';
      exception when query_canceled then
        return 'canceled';
      end $$`);
    const live = await sql.watch<{ how: string; v: number }>("select stubborn(0.2) as how, v from quick where id = 11", []);
    try {
      assert.equal(live.data[0]!.how, "slept");
      for (let i = 0; i < 3; i++) {
        await sql.query("update quick set v = v + 1 where id = 11");
        await live.sync();
        assert.equal(live.data[0]!.how, "slept");
      }
    } finally {
      await live.close();
    }
  });

  test("kyber.rerun_timeout ends a live query a helper runs, by name; one that takes no notice of it ends the helper alone, and is refused from then on", { timeout: 90_000 }, async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    await sql.query(`create function deaf(seconds float8) returns int language plpgsql as $$
      declare i int := 0; slept text;
      begin
        while i < seconds loop
          begin
            slept := pg_sleep(1)::text;
          exception when query_canceled then null;
          end;
          i := i + 1;
        end loop;
        return 1;
      end $$`);
    // Every run starts in a helper: one this worker starts itself, and cuts short for a helper to take, can catch that cancel too, and then it ends the worker, as without helpers.
    await set({ "kyber.rerun_timeout": 500, "kyber.rerun_helper_ms": 0 });
    try {
      const quick = await sql.watch("select v from quick where id = 2", []);
      const { worker } = await server();
      await assert.rejects(sql.watch("select busy(5) as b, id from quick where id = 12", []), (e) => e instanceof LiveError && /kyber\.rerun_timeout \(500 ms\)/.test(e.message));
      await assert.rejects(sql.watch("select deaf(60) as b, id from quick where id = 12", []), (e) => e instanceof LiveError && /ended kyber's last worker or helper/.test(e.message));
      await sql.query("update quick set v = v + 1 where id = 2");
      await quick.sync();
      assert.equal((await server()).worker, worker, "the worker went on");
      await quick.close();
    } finally {
      await reset("kyber.rerun_timeout", "kyber.rerun_helper_ms");
    }
  });

  test("a result of eight megabytes from a helper is whole", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    await sql.query("create table wide (id int primary key, v int not null, pad text not null)");
    await sql.query("insert into wide select g, 0, repeat(md5(g::text), 30) from generate_series(1, 8000) g");
    const text = "select id, v, pad, md5(pad || v) as sum from wide order by id";
    const live = await sql.watch<{ id: number }>(text, [], { key: (r) => r.id });
    try {
      await until("a helper made its first run", async () => (await server()).helper_runs > 0);
      const before = await server();
      await sql.query("update wide set v = 1 where id % 3 = 0");
      await live.sync();
      await sameAsRun(live.data, sql, text);
      await until("and the next", async () => (await server()).helper_runs > before.helper_runs);
    } finally {
      await live.close();
    }
  });

  test("helpers check an expensive query's state on the delta path", { timeout: 60_000 }, async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    await set({ "kyber.rerun_helper_ms": 5, "kyber.delta_check_seconds": 1 });
    try {
      await sql.query("create table checked (id int primary key, owner int not null, v int not null) with (autovacuum_enabled = false)");
      await sql.query("insert into checked select g, g % 3, 0 from generate_series(1, 60000) g");
      await sql.query("analyze checked");
      const text = "select id, v, md5(v::text || id) as sum from checked where owner = 1 and id < 30000 order by id";
      const live = await sql.watch<{ id: number }>(text, [], { key: (r) => r.id });
      try {
        const before = await server();
        await until("a helper checks it", async () => {
          await sql.query("update checked set v = v + 1 where id = 4");
          await live.sync();
          await sleep(100);
          return (await server()).helper_checks >= before.helper_checks + 2;
        }, 30_000);
        const after = await server();
        assert.ok(after.deltas > before.deltas);
        assert.equal(after.delta_mismatches, 0);
        await sameAsRun(live.data, sql, text);
      } finally {
        await live.close();
      }
    } finally {
      await reset("kyber.rerun_helper_ms", "kyber.delta_check_seconds");
    }
  });

  faultsTest("a wrong row on the delta path that a helper's check finds is repaired by the worker's own", { timeout: 60_000 }, async () => {
    // The commit ring's worker makes every run itself.
    if (ring) return;
    await sql.query("create table planted (id int primary key, owner int not null, v int not null) with (autovacuum_enabled = false)");
    await sql.query("insert into planted select g, g % 3, 0 from generate_series(1, 60000) g");
    await sql.query("analyze planted");
    await set({ "kyber.rerun_helper_ms": 5, "kyber.delta_check_seconds": 1, "kyber.delta_probation": 0, "kyber.delta_faults": 1 });
    try {
      const text = "select id, v, md5(v::text || id) as sum from planted where owner = 1 and id < 30000 order by id";
      const live = await sql.watch<{ id: number }>(text, [], { key: (r) => r.id });
      try {
        // One value wrong, which the next change of its row would put right.
        await sql.query("update planted set v = v + 1 where id = 4");
        await live.sync();
        await until("a check finds it", async () => (await server()).delta_mismatches > 0);
        assert.ok((await server()).helper_checks > 0, "a helper's");
        await until("a run repairs it", async () => !/~/.test(JSON.stringify(live.data)));
        await sameAsRun(live.data, sql, text);
        assert.equal(live.repairCount, 0, "the worker repaired it, not the client");
      } finally {
        await live.close();
      }
    } finally {
      await reset("kyber.rerun_helper_ms", "kyber.delta_check_seconds", "kyber.delta_probation", "kyber.delta_faults");
    }
  });

  test("kyber.rerun_helpers set to 0 while queries wait for one: the worker makes their runs", async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    const texts = [1, 2, 3, 4, 5, 6].map((i) => `select busy(0.3) as b, id, v from quick where id = ${i + 10}`);
    const lives = await Promise.all(texts.map((text) => sql.watch(text, [])));
    const conf = new Postgres(url!, { max: 1 });
    await conf.query("load 'kyber'");
    try {
      // A server's setting is read at a reload, and a database's only as its worker starts.
      await admin.query(`alter database ${name} reset kyber.rerun_helpers`);
      await conf.query("alter system set kyber.rerun_helpers = 2");
      await conf.query("select pg_reload_conf()");
      await restartWorker(admin, name);
      await sql.query("update quick set v = v + 1");
      await until("helpers run them", async () => (await running("busy(0.3)")).length === 2);
      await conf.query("alter system reset kyber.rerun_helpers");
      await conf.query("select pg_reload_conf()");
      await Promise.all(lives.map((l) => l.sync({ timeout: 30_000 })));
      for (const [i, live] of lives.entries()) await sameAsRun(live.data, sql, texts[i]!);
    } finally {
      await Promise.all(lives.map((l) => l.close()));
      await conf.query("alter system reset kyber.rerun_helpers");
      await conf.query("select pg_reload_conf()");
      await conf.end();
      await admin.query(`alter database ${name} set kyber.rerun_helpers = 2`);
      await restartWorker(admin, name);
    }
  });

  test("random commits while every run is a helper's: each result is a fresh run's, with no repair", { timeout: 120_000 }, async (t) => {
    if (ring) return t.skip("the commit ring's worker makes every run itself");
    await set({ "kyber.rerun_helper_ms": 0 });
    const random = randomFrom(25472);
    await sql.query("create table parts (id int primary key, owner int not null, v int not null)");
    await sql.query("create table tags (id int primary key, part int not null, tag text not null)");
    await sql.query("create index on tags (part)");
    await sql.query("insert into parts select g, g % 6, g from generate_series(1, 120) g");
    await sql.query("insert into tags select g, g % 120 + 1, 't' || g % 7 from generate_series(1, 300) g");
    const texts = [
      "select id, v from parts where owner = 1 order by id",
      "select id, v from parts where v > 100 order by v desc, id limit 10",
      "select p.id, p.v, t.tag, t.id as tid from parts p join tags t on t.part = p.id where p.owner = 2 order by p.id, t.id",
      "select owner, count(*)::int as n, sum(v)::int as total from parts group by owner order by owner",
      "select tag, count(*)::int as n from tags where part < 50 group by tag order by tag",
      "select id, owner, rank() over (partition by owner order by v desc, id)::int as r from parts where owner < 3 order by owner, r, id",
      "select p.id from parts p where exists (select 1 from tags t where t.part = p.id and t.tag = 't3') order by p.id",
      "select distinct tag from tags where part > 60 order by tag",
    ];
    const lives = await Promise.all(texts.map((text) => sql.watch(text, [])));
    try {
      let id = 1000;
      const write = async () => {
        const n = random(8);
        if (n === 0) await sql.query("insert into parts values ($1, $2, $3)", [++id, random(6), random(200)]);
        else if (n === 1) await sql.query("delete from parts where id = $1", [random(120) + 1]);
        else if (n === 2) await sql.query("update parts set owner = $1 where id = $2", [random(6), random(120) + 1]);
        else if (n === 3) await sql.query("insert into tags values ($1, $2, $3)", [++id, random(120) + 1, `t${random(7)}`]);
        else if (n === 4) await sql.query("delete from tags where id = $1", [random(300) + 1]);
        else if (n === 5) await sql.query("update tags set tag = $1 where part = $2", [`t${random(7)}`, random(120) + 1]);
        else await sql.query("update parts set v = $1 where id = $2", [random(200), random(120) + 1]);
      };
      for (let round = 0; round < 40; round++) {
        await Promise.all([0, 1, 2].map(async () => { for (let i = 0; i < 1 + random(5); i++) await write(); }));
        await Promise.all(lives.map((l) => l.sync()));
        for (const [i, live] of lives.entries()) await sameAsRun(live.data, sql, texts[i]!, `round ${round}`);
      }
      const after = await server();
      assert.ok(after.helper_runs > 0);
      assert.equal(after.delta_mismatches, 0);
      for (const live of lives) assert.equal(live.repairCount, 0);
    } finally {
      await Promise.all(lives.map((l) => l.close()));
      await reset("kyber.rerun_helper_ms");
    }
  });
});
