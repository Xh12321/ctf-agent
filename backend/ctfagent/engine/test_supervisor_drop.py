"""御主收回排队 Intent：解析、授权、持久化与 binding 隔离。"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from .advisor_bind import compile_binding
from .ai_supervisor import (
    SUPERVISOR_SYSTEM,
    SupervisorPlan,
    parse_supervisor_plan,
    plan_is_usable,
)
from .supervise import LoopSupervisor


class SupervisorDropParsingTests(unittest.TestCase):
    def test_drop_only_is_usable_and_ids_are_normalized(self) -> None:
        plan = parse_supervisor_plan(
            '{"drop":[12," 12 ",0,"0"," i_9 ","i_9",true,{"id":"bad"}]}'
        )
        self.assertEqual(plan.drop, ["12", "0", "i_9"])
        self.assertEqual(plan.next_plan, "")
        self.assertTrue(plan_is_usable(plan))
        self.assertTrue(plan_is_usable(SupervisorPlan(drop=["i_1"])))
        self.assertFalse(plan_is_usable(SupervisorPlan()))

        scalar = parse_supervisor_plan('{"drop":42}')
        self.assertEqual(scalar.drop, ["42"])
        self.assertEqual(scalar.next_plan, "")

    def test_system_prompt_documents_safe_drop_only_coordination(self) -> None:
        self.assertIn('"drop": [', SUPERVISOR_SYSTEM)
        self.assertIn("新事实已淘汰、与其它方向重复或明显低价值", SUPERVISOR_SYSTEM)
        self.assertIn("active/verified/disproved/claimed", SUPERVISOR_SYSTEM)
        self.assertIn("drop-only", SUPERVISOR_SYSTEM)


class SupervisorDropBehaviorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        from ..db import db

        self.db = db
        self.td = tempfile.TemporaryDirectory()
        self.old_path = db.path
        self.old_conn = db._conn
        db._conn = None
        db.path = os.path.join(self.td.name, "supervisor-drop.db")
        await db.connect()
        from ..db import now

        ts = now()
        await db.execute(
            """INSERT INTO projects(
                   id, name, kind, target, config, status, created_at, updated_at
               ) VALUES(?,?,?,?,?,?,?,?)""",
            ("p_drop", "drop", "single", "app.example.com", "{}", "running", ts, ts),
        )
        self.supervisor = LoopSupervisor("p_drop", "r_drop")

    async def asyncTearDown(self) -> None:
        await self.db.close()
        self.db.path = self.old_path
        self.db._conn = self.old_conn
        self.td.cleanup()

    async def _add_intent(
        self, iid: str, *, status: str = "open", attempts: int = 0,
        tactic: str = "web_inject",
    ) -> dict:
        from ..db import now
        from ..graph import store as gstore

        ts = now()
        await self.db.execute(
            """INSERT INTO intents(
                   id, project_id, description, est_success, status, strategy_key,
                   priority, attempt_count, created_at, updated_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (
                iid, "p_drop", iid, 0.5, status, f"node::{tactic}",
                0.5, attempts, ts, ts,
            ),
        )
        row = await gstore.get_intent("p_drop", iid)
        self.assertIsNotNone(row)
        return row

    async def _status(self, iid: str) -> dict:
        row = await self.db.fetchone(
            "SELECT status, attempt_count, result_summary, updated_at "
            "FROM intents WHERE project_id='p_drop' AND id=?", (iid,),
        )
        self.assertIsNotNone(row)
        return row

    async def _apply(self, plan: SupervisorPlan, opens: list | None) -> list | None:
        with patch(
            "ctfagent.engine.supervise.compile_binding", wraps=compile_binding,
        ) as compile_mock:
            await self.supervisor._apply_plan(
                plan, repeats=[], open_intents=opens, bind_flags={},
            )
        return compile_mock.call_args.kwargs["open_intents"]

    async def _drop_logs(self) -> list[dict]:
        rows = await self.db.fetchall(
            "SELECT payload FROM events WHERE project_id='p_drop' AND type='log'"
        )
        out = []
        for row in rows:
            payload = json.loads(row["payload"] or "{}")
            if "御主收回" in str(payload.get("message") or ""):
                out.append(payload)
        return out

    async def test_drop_only_defers_open_and_excludes_it_from_binding(self) -> None:
        from ..graph import store as gstore

        await self._add_intent("i_open", tactic="content_enum")
        opens = [await gstore.get_intent("p_drop", "i_open")]
        plan = parse_supervisor_plan('{"drop":["i_open"]}')
        self.assertTrue(plan_is_usable(plan))

        candidates = await self._apply(plan, opens)

        self.assertEqual(candidates, [])
        row = await self._status("i_open")
        self.assertEqual(row["status"], "deferred")
        self.assertEqual(row["attempt_count"], 0)
        self.assertIn("御主收回", row["result_summary"])
        self.assertNotIn("i_open", self.supervisor.binding.must_intents)
        self.assertEqual(self.supervisor.binding.next_plan, "")
        logs = await self._drop_logs()
        self.assertEqual(len(logs), 1)
        self.assertIn("i_open", logs[0]["message"])

    async def test_duplicate_drop_is_idempotent_and_later_binding_does_not_revive(self) -> None:
        from ..graph import store as gstore

        await self._add_intent("i_drop", tactic="content_enum")
        await self._add_intent("i_keep", tactic="web_inject")
        plan = SupervisorPlan(
            next_plan="保留有价值方向",
            must_intents=["i_drop", "i_keep"],
            drop=["i_drop", "i_drop"],
        )
        opens = [
            await gstore.get_intent("p_drop", "i_drop"),
            await gstore.get_intent("p_drop", "i_keep"),
        ]

        candidates = await self._apply(plan, opens)
        self.assertEqual([it["id"] for it in candidates], ["i_keep"])
        self.assertNotIn("i_drop", self.supervisor.binding.must_intents)
        self.assertIn("i_keep", self.supervisor.binding.must_intents)
        first = await self._status("i_drop")
        self.assertEqual(len(await self._drop_logs()), 1)

        # 第二次读到的是真实 deferred 状态：仍过滤，但不重复更新或记日志。
        opens = await gstore.list_open_intents("p_drop", limit=50)
        repeat = SupervisorPlan(
            next_plan="重复收回", must_intents=["i_drop"], drop=["i_drop", "i_drop"],
        )
        candidates = await self._apply(repeat, opens)
        self.assertNotIn("i_drop", {it["id"] for it in candidates or []})
        self.assertNotIn("i_drop", self.supervisor.binding.must_intents)
        second = await self._status("i_drop")
        self.assertEqual(second["updated_at"], first["updated_at"])
        self.assertEqual(len(await self._drop_logs()), 1)

        # 后续方案即使再次点名，真实 deferred 状态与 frontier 都不会让它复活。
        opens = await gstore.list_open_intents("p_drop", limit=50)
        later = SupervisorPlan(next_plan="后续方案", must_intents=["i_drop"])
        await self._apply(later, opens)
        self.assertNotIn("i_drop", self.supervisor.binding.must_intents)
        frontier = await gstore.list_frontier_intents("p_drop", limit=10)
        self.assertNotIn("i_drop", {it["id"] for it in frontier})
        self.assertEqual((await self._status("i_drop"))["status"], "deferred")

    async def test_protected_started_claimed_and_unknown_ids_are_unchanged(self) -> None:
        from ..graph import store as gstore

        specs = [
            ("i_active", "active", 1, "weaponize"),
            ("i_verified", "verified", 1, "flag_hunt"),
            ("i_disproved", "disproved", 1, "content_enum"),
            ("i_claimed", "claimed", 0, "hop_auth"),
            ("i_started", "open", 1, "file_read_chain"),
            ("i_claimed_open", "open", 0, "access_control"),
        ]
        rows = []
        for iid, status, attempts, tactic in specs:
            rows.append(await self._add_intent(
                iid, status=status, attempts=attempts, tactic=tactic,
            ))
        # 库中真实存在、但未出现在本轮 open_intents 白名单里的项也绝不能撤。
        await self._add_intent("i_outside_snapshot", status="open", tactic="protocol_model")
        self.supervisor.claimed_ids = ["i_claimed_open"]

        # 写前状态已变成 active：旧 open 快照不能授权覆盖新状态。
        stale = await self._add_intent("i_stale_open", status="open", tactic="priv_enum")
        rows.append(stale)
        await gstore.set_intent_status("p_drop", "i_stale_open", "active", run_id="other")

        plan = SupervisorPlan(
            next_plan="只处理合法候选",
            drop=[r["id"] for r in rows] + ["i_outside_snapshot", "i_unknown"],
        )
        candidates = await self._apply(plan, rows)
        self.assertEqual(len(candidates or []), len(rows))

        expected = {
            "i_active": "active",
            "i_verified": "verified",
            "i_disproved": "disproved",
            "i_claimed": "claimed",
            "i_started": "open",
            "i_claimed_open": "open",
            "i_stale_open": "active",
            "i_outside_snapshot": "open",
        }
        for iid, status in expected.items():
            self.assertEqual((await self._status(iid))["status"], status, iid)
        self.assertEqual(await self._drop_logs(), [])

    async def test_missing_open_intents_safely_skips_without_database_lookup(self) -> None:
        await self._add_intent("i_open")
        for opens in (None, []):
            plan = SupervisorPlan(next_plan="安全跳过", drop=["i_open"])
            with patch(
                "ctfagent.engine.supervise.gstore.get_intent", new=AsyncMock(),
            ) as get_mock, patch(
                "ctfagent.engine.supervise.gstore.set_intent_status", new=AsyncMock(),
            ) as set_mock:
                with patch(
                    "ctfagent.engine.supervise.compile_binding", wraps=compile_binding,
                ):
                    await self.supervisor._apply_plan(
                        plan, repeats=[], open_intents=opens, bind_flags={},
                    )
            get_mock.assert_not_awaited()
            set_mock.assert_not_awaited()
            self.assertEqual((await self._status("i_open"))["status"], "open")
        self.assertEqual(await self._drop_logs(), [])


if __name__ == "__main__":
    unittest.main()
