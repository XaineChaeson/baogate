"""Offline batch authorization tests using the synthetic server and device signers."""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(ROOT), str(ROOT / "tests"), *sys.path]):
    import test_server as fixture


def public():
    return fixture.cli.public(fixture.ed().public_key())


class Batch(unittest.TestCase):
    def setUp(self):
        # Compose the existing fixture instead of rediscovering its test methods.
        self.h = fixture.BrokerTest()
        self.addCleanup(self.h.doCleanups)
        with patch.object(sys, "path", [str(ROOT), *sys.path]), patch.dict(os.environ, BAOGATE_LOGIN="passkey"):
            self.h.setUp()
        self.h.bootstrap()
        self.server = self.h.server
        self.devices = {}

    def join(self, name, mode="client", *, attach=None):
        body = dict(op="join", name=name, mode=mode, platform="Linux")
        if mode in ("both", "target"):
            body.update(address=f"192.0.2.{len(self.devices)+1}", port=22, host_key=public())
        if attach is not None:
            body["attach_host_key"] = attach
        config = dict(server=fixture.ORIGIN, join=body, **fixture.cli.identity())
        status = fixture.cli.request(config, body)
        self.assertEqual(status["status"], "pending")
        config["id"] = status["id"]
        self.devices[config["id"]] = config
        return config["id"]

    def imported(self, number):
        ident, name, key = f"{number:032x}", f"storage-{number}", public()
        with self.server.app.app_context(), self.server.db() as con:
            con.execute("""INSERT INTO devices(id,name,mode,platform,status,address,port,host_key,
                        principal,user,ca,aliases,imported,created)
                        VALUES(?,?,'target','Linux','active',?,22,?,?,'operator',?,'[]',1,?)""",
                        (ident, name, f"192.0.2.{number}", key, "previous-" + name, public(), self.server.now()))
        return ident, name, key

    def request(self, ident, op, **fields):
        return fixture.cli.request(self.devices[ident], dict(op=op, **fields))

    def state(self):
        """Snapshot business data, including audit records, independently of the API."""
        with self.server.app.app_context():
            con = self.server.db()
            return {name: [tuple(row) for row in con.execute("SELECT * FROM " + name + " ORDER BY 1,2")]
                    for name in ("devices", "grants", "events", "flags", "ssh_accounts", "account_grants")}

    def edges(self):
        return set(self.state()["grants"])

    def rows(self):
        return {row["id"]: row for row in self.h.get("overview")["devices"]}

    def plan(self, action, ids, **fields):
        rev = self.h.get("overview")["revision"]
        self.assertIsInstance(rev, str)
        self.assertTrue(rev)
        return dict(action=action, ids=ids, revision=rev, **fields)

    def preview(self, plan):
        before = self.state()
        result = self.h.api("batch", dict(plan, preview=True))
        self.assertEqual(before, self.state(), "Preview changed device state, grants or audit records")
        self.assertIsInstance(result["confirmation"], str)
        self.assertTrue(result["confirmation"])
        for field in ("added", "removed"):
            self.assertTrue(all(type(pair) is list and len(pair) == 2 and pair[0] != pair[1]
                                for pair in result[field]))
            self.assertEqual(len(set(map(tuple, result[field]))), len(result[field]))
        self.assertEqual(len(set(result["changed"])), len(result["changed"]))
        self.assertIs(type(result["skipped_self"]), int)
        return dict(plan, confirmation=result["confirmation"]), result

    def apply(self, action, ids, **fields):
        plan = self.plan(action, ids, **fields)
        commit, preview = self.preview(plan)
        before = self.edges()
        self.assertIs(self.h.api("batch", commit)["ok"], True)
        after = self.edges()
        self.assertEqual(after - before, set(map(tuple, preview["added"])))
        self.assertEqual(before - after, set(map(tuple, preview["removed"])))
        return preview

    def denied(self, plan, statuses=(400, 409), *, path="batch"):
        before = self.state()
        reply = self.h.browser.post("/api/" + path, base_url=fixture.ORIGIN, json=plan,
                                    headers={"Origin": fixture.ORIGIN, "X-CSRF-Token": self.h.csrf})
        self.assertIn(reply.status_code, statuses, path)
        self.assertEqual(before, self.state(), "Rejected action left partial changes")

    def active(self, *modes):
        ids = [self.join("device-" + str(len(self.devices) + 1), mode) for mode in modes]
        self.apply("approve", ids, targets=[], clients=[])
        for ident, mode in zip(ids, modes):
            if mode in ("target", "both"):
                self.assertEqual(self.request(ident, "installed")["status"], "active")
        return ids

    def access(self, ids, peers, operation="add", direction="outgoing"):
        return self.apply("access", ids, peers=peers, direction=direction, operation=operation)

    def test_mixed_approval_and_install_boundary(self):
        operator, server = self.active("client", "target")
        laptop, host, both = self.join("laptop"), self.join("host", "target"), self.join("both", "both")
        ids = [laptop, host, both]
        result = self.apply("approve", ids, clients=[operator], targets=[server])
        self.assertEqual(set(result["changed"]), set(ids))
        self.assertEqual(self.edges(), {(operator, host), (operator, both), (laptop, server), (both, server)})
        rows = self.rows()
        self.assertEqual(rows[laptop]["status"], "active")
        self.assertEqual(rows[host]["status"], "installing")
        self.assertEqual(rows[both]["status"], "installing")
        self.assertEqual(self.request(operator, "list")["targets"], [])
        with self.assertRaisesRegex(fixture.cli.Error, "403"):
            self.request(both, "list")
        for target in (host, both):
            self.request(target, "installed")
        self.assertEqual({t["id"] for t in self.request(operator, "list")["targets"]}, {host, both})

    def test_add_remove_replace_and_self(self):
        a, b, c = self.active("both", "both", "both")
        result = self.access([a, b], [a, b, c])
        self.assertEqual(result["skipped_self"], 2)
        self.assertEqual(self.edges(), {(a, b), (b, a), (a, c), (b, c)})
        self.access([a, c], [b], "remove", "incoming")
        self.assertEqual(self.edges(), {(a, b), (a, c)})
        self.access([a, c], [b], "add", "incoming")
        self.access([c], [b], "replace", "incoming")
        self.assertEqual(self.edges(), {(a, b), (b, a), (b, c)})
        self.access([a, b], [c], "replace")
        self.assertEqual(self.edges(), {(a, c), (b, c)})
        self.access([a, b], [], "replace")
        self.assertFalse(self.edges())

    def test_replace_does_not_erase_installing_grants(self):
        client, target = self.active("client", "target")
        new = self.join("installing", "both")
        self.apply("approve", [new], targets=[target], clients=[client])
        self.access([client], [target])
        self.access([client], [], "replace")
        self.assertEqual(self.edges(), {(client, new), (new, target)})
        self.access([target], [client], "add", "incoming")
        self.access([target], [], "replace", "incoming")
        self.assertEqual(self.edges(), {(client, new), (new, target)})
        self.request(new, "installed")
        self.assertEqual([t["id"] for t in self.request(client, "list")["targets"]], [new])

    def test_effective_roles_and_device_enrollment_are_separate(self):
        client, host, both = self.active("client", "target", "both")
        row = self.rows()[host]
        self.assertEqual((row["enrolled_mode"], row["mode"]), ("target", "target"))
        self.assertTrue(row["can_initiate"] and row["can_receive"])
        self.assertFalse(self.rows()[client]["can_receive"])
        self.apply("role", [host], mode="both")
        self.access([host], [both])
        self.access([client], [host])
        reply = self.request(host, "status")
        fixture.cli.validate_status(self.devices[host], reply)
        self.assertEqual((reply["mode"], reply["role"]), ("target", "both"))
        self.assertEqual([t["id"] for t in self.request(host, "list")["targets"]], [both])
        # A repeated, authenticated join must preserve the administrator's role change.
        self.assertEqual(fixture.cli.request(self.devices[host], self.devices[host]["join"])["id"], host)
        self.assertEqual(self.rows()[host]["enrolled_mode"], "target")
        self.assertEqual(self.rows()[host]["mode"], "both")
        self.apply("role", [host], mode="client")
        self.assertEqual(self.edges(), {(host, both)})
        with self.assertRaisesRegex(fixture.cli.Error, "403"):
            self.request(client, "sign", target=host, public_key=public())
        self.apply("role", [host], mode="target")
        self.assertFalse(self.edges())
        with self.assertRaisesRegex(fixture.cli.Error, "403"):
            self.request(host, "sign", target=both, public_key=public())
        self.h.issuer.sign.assert_not_called()
        self.access([client], [host])
        self.apply("role", [client, host], mode="off")
        self.assertEqual(self.edges(), {(client, host)})
        with self.assertRaisesRegex(fixture.cli.Error, "403"):
            self.request(client, "list")
        self.apply("role", [host], mode="both")
        self.apply("role", [client], mode="client")
        self.assertEqual(self.edges(), {(client, host)})
        self.assertEqual([t["id"] for t in self.request(client, "list")["targets"]], [host])

    def test_imported_target_and_client_capabilities(self):
        laptop, host = self.active("client", "target")
        imported, _, _ = self.imported(180)
        row = self.rows()[imported]
        self.assertFalse(row["can_initiate"])
        self.assertTrue(row["can_receive"])
        for ids, mode in (([host, imported], "both"), ([host, laptop], "target"),
                          ([laptop], "both"), ([imported], "client")):
            self.denied(dict(self.plan("role", ids, mode=mode), preview=True))
        self.access([laptop], [imported])
        self.apply("role", [imported], mode="off")
        self.assertEqual(self.edges(), {(laptop, imported)})
        self.assertEqual(self.request(laptop, "list")["targets"], [])
        self.apply("role", [imported], mode="target")
        self.assertFalse(self.rows()[imported]["can_initiate"])

    def test_pause_and_resume_restore_each_effective_role_without_reissuing_grants(self):
        client, host, both = ids = self.active("client", "both", "target")
        self.apply("role", [host], mode="target")
        self.apply("role", [both], mode="both")
        self.access([client], [host, both])
        self.access([both], [host])
        edges = self.edges()
        expected = {client: "client", host: "target", both: "both"}
        paused = self.apply("role", ids, mode="off")
        self.assertEqual(paused["removed"], [])
        self.assertEqual(self.edges(), edges)
        rows = self.rows()
        self.assertEqual({i: rows[i]["resume_mode"] for i in ids}, expected)
        for ident in ids:
            self.assertEqual(rows[ident]["mode"], "off")
            self.assertEqual(self.request(ident, "status")["role"], "off")
            with self.assertRaisesRegex(fixture.cli.Error, "403"):
                self.request(ident, "list")
        with self.assertRaisesRegex(fixture.cli.Error, "403"):
            self.request(client, "sign", target=host, public_key=public())
        self.h.issuer.sign.assert_not_called()
        commit, preview = self.preview(self.plan("role", ids, mode="resume"))
        self.assertEqual(preview["modes"], expected)
        self.assertEqual((preview["added"], preview["removed"]), ([], []))
        self.denied(dict(commit, mode="both"))
        self.h.api("batch", commit)
        self.assertEqual(self.edges(), edges)
        rows = self.rows()
        self.assertEqual({i: rows[i]["mode"] for i in ids}, expected)
        self.assertCountEqual([t["id"] for t in self.request(client, "list")["targets"]], [host, both])
        self.h.target = self.devices[host]
        self.assertIn("certificate", self.request(both, "sign", target=host, public_key=public()))

    def test_resume_does_not_guess_previous_role_for_old_off_records(self):
        client, host = self.active("client", "target")
        self.apply("role", [client], mode="off")
        # A pre-upgrade off device has an enrollment mode but no recorded role to resume.
        with self.server.app.app_context(), self.server.db() as con:
            con.execute("UPDATE devices SET mode='off' WHERE id=?", (host,))
            con.execute("INSERT INTO flags VALUES(?,?)", ("enrolled:" + host, "target"))
        rows = self.rows()
        self.assertIsNone(rows[host]["resume_mode"])
        self.assertEqual(rows[client]["resume_mode"], "client")
        self.denied(dict(self.plan("role", [client, host], mode="resume"), preview=True))
        self.assertEqual(self.rows()[client]["mode"], "off")
        self.apply("role", [host], mode="target")
        self.assertEqual(self.rows()[host]["mode"], "target")

    def test_replace_preserves_paused_peers_but_explicit_removal_takes_effect(self):
        a, b, c = self.active("both", "both", "both")
        self.access([a], [b, c])
        self.access([b, c], [a])
        self.apply("role", [b], mode="off")
        self.access([a], [], "replace")
        self.access([a], [], "replace", "incoming")
        self.assertEqual(self.edges(), {(a, b), (b, a)})
        self.h.api(f"devices/{a}/access", dict(previous=[b], targets=[]))
        self.assertEqual(self.edges(), {(a, b), (b, a)})
        self.assertEqual(self.request(a, "list")["targets"], [])
        with self.assertRaisesRegex(fixture.cli.Error, "403"):
            self.request(a, "sign", target=b, public_key=public())
        for source, target in ((b, c), (c, b)):
            for operation in ("add", "replace"):
                plan = self.plan("access", [source], direction="outgoing", operation=operation, peers=[target])
                self.denied(dict(plan, preview=True))
            previous = self.rows()[source]["targets"]
            self.denied(dict(previous=previous, targets=[target]), path=f"devices/{source}/access")
        self.access([a], [b], "remove")
        self.access([b], [a], "remove")
        self.assertFalse(self.edges())
        self.apply("role", [b], mode="resume")
        self.assertEqual(self.request(a, "list")["targets"], [])
        self.assertEqual(self.request(b, "list")["targets"], [])

    def test_revoke_paused_device_invalidates_resume_and_removes_grants(self):
        a, b = self.active("both", "both")
        self.access([a, b], [a, b])
        self.apply("role", [a], mode="off")
        commit, _ = self.preview(self.plan("role", [a], mode="resume"))
        revoked = self.apply("revoke", [a])
        self.assertCountEqual(revoked["removed"], [[a, b], [b, a]])
        self.denied(commit, (409,))
        self.denied(dict(self.plan("role", [a], mode="resume"), preview=True))
        self.assertEqual(self.request(a, "status")["status"], "revoked")
        self.assertFalse(self.edges())

    def test_bulk_attach_preserves_host_identity_paused_state_and_access(self):
        laptop, = self.active("client")
        hosts = [self.imported(i) for i in (180, 181)]
        first, second = [h[0] for h in hosts]
        self.access([laptop], [first, second])
        self.apply("role", [second], mode="off")
        original = self.request(laptop, "list")["targets"]
        pending = [self.join(name, attach=key) for _, name, key in hosts]
        preview = self.apply("approve", pending, targets=[], clients=[])
        self.assertEqual((preview["added"], preview["removed"], preview["account_removed"]), ([], [], []))
        self.assertEqual(self.edges(), {(laptop, first), (laptop, second)})
        self.assertEqual(self.request(laptop, "list")["targets"], original)
        rows = self.rows()
        self.assertEqual(set(rows), {first, second, laptop})
        self.assertEqual(rows[second]["resume_mode"], "target")
        for host, wire_id, role in zip((first, second), pending, ("target", "off")):
            row = rows[host]
            self.assertEqual((row["mode"], row["enrolled_mode"]), (role, "client"))
            self.assertTrue(row["can_initiate"] and row["can_receive"] and row["imported"])
            self.assertEqual(row["ssh_user"], "operator")
            config = self.devices[wire_id]
            for status in (self.request(wire_id, "status"), fixture.cli.request(config, config["join"])):
                fixture.cli.validate_status(config, status)
                self.assertEqual((status["id"], status["role"], status["mode"]), (wire_id, role, "client"))
            with self.assertRaisesRegex(fixture.cli.Error, "403"):
                self.request(wire_id, "list")
            self.denied(dict(previous=[], targets=[first]), path=f"devices/{wire_id}/access")
        self.apply("role", [second], mode="resume")
        self.assertEqual(self.rows()[second]["mode"], "target")
        self.apply("role", [first, second], mode="both")
        self.assertEqual(self.request(pending[0], "list")["targets"], [])
        self.access([first], [second])
        self.assertEqual([t["id"] for t in self.request(pending[0], "list")["targets"]], [second])

    def test_attach_batches_reject_mixed_approvals_duplicate_hosts_and_new_grants(self):
        laptop, target = self.active("client", "target")
        first, name, key = self.imported(180)
        second, other_name, other_key = self.imported(181)
        one, two = self.join(name, attach=key), self.join(other_name, attach=other_key)
        duplicate = self.join(name, attach=key)
        plain = self.join("ordinary")
        for ids, targets, clients in (([one, plain], [], []), ([plain, two], [], []),
                                      ([one, duplicate], [], []), ([one, two], [target], []),
                                      ([one], [target], []), ([one, two], [], [laptop])):
            self.denied(dict(self.plan("approve", ids, targets=targets, clients=clients), preview=True))
        self.denied({}, path=f"devices/{one}/approve")
        self.denied({"targets": [target]}, path=f"devices/{two}/approve")
        for ids in ([one, plain], [one, duplicate]):
            self.denied(dict(self.plan("reject", ids), preview=True))
        self.apply("reject", [one, two])
        for ident in (one, two):
            self.assertEqual(self.request(ident, "status")["status"], "rejected")
        rows = self.rows()
        for ident in (first, second):
            self.assertFalse(rows[ident]["can_initiate"])
            self.assertEqual((rows[ident]["mode"], rows[ident]["status"]), ("target", "active"))
        self.assertEqual(rows[plain]["status"], "pending")
        self.assertEqual(rows[duplicate]["status"], "pending")

    def test_revocation_stops_certificate_issuance(self):
        client, host, peer = self.active("client", "target", "both")
        self.access([client, peer], [host])
        self.access([client], [peer])
        self.h.target = self.devices[host]
        self.assertIn("certificate", self.request(client, "sign", target=host, public_key=public()))
        self.apply("revoke", [host, peer])
        self.assertFalse(self.edges())
        self.assertEqual(self.request(client, "list")["targets"], [])
        for source, target in ((client, host), (client, peer), (peer, host)):
            with self.assertRaisesRegex(fixture.cli.Error, "403"):
                self.request(source, "sign", target=target, public_key=public())
        self.h.issuer.sign.assert_called_once()

    def test_confirmation_is_exact_session_bound_and_expires(self):
        a, b = self.join("first"), self.join("second")
        plan = self.plan("reject", [a, b])
        commit, _ = self.preview(plan)
        for change in ({"ids": [a]}, {"action": "approve", "targets": [], "clients": []},
                       {"revision": "0"*64}, {"confirmation": "x"*64}):
            self.denied({**commit, **change}, (409,))
        with patch.object(self.server, "now", return_value=self.server.now() + 301):
            self.denied(commit, (409,))
        self.h.browser = self.server.app.test_client()
        self.h.get("session")
        self.h.ceremony()
        self.denied(commit, (409,))
        self.apply("reject", [a, b])
        self.assertEqual({row["status"] for row in self.rows().values()}, {"rejected"})

    def test_access_changes_and_replay_are_rejected(self):
        client, t1, t2 = self.active("client", "target", "target")
        plan = self.plan("access", [client], direction="outgoing", operation="add", peers=[t1])
        commit, _ = self.preview(plan)
        self.denied(dict(commit, peers=[t2]), (409,))
        self.denied(dict(commit, operation="replace"), (409,))
        self.assertTrue(self.h.api("batch", commit)["ok"])
        self.denied(commit, (409,))
        self.assertEqual(self.edges(), {(client, t1)})
        self.denied(dict(plan, preview=True), (409,))

    def test_old_preview_cannot_restore_a_removed_grant(self):
        client, t1, t2 = self.active("client", "target", "target")
        self.access([client], [t1])
        plan = self.plan("access", [client], direction="outgoing", operation="replace", peers=[t1, t2])
        commit, _ = self.preview(plan)
        self.access([client], [t1], "remove")
        self.denied(commit, (409,))
        self.assertFalse(self.edges())

    def test_heartbeat_is_safe_but_identity_change_invalidates_preview(self):
        client, host = self.active("client", "target")
        plan = self.plan("access", [client], direction="outgoing", operation="add", peers=[host])
        commit, _ = self.preview(plan)
        with patch.object(self.server, "now", return_value=self.server.now() + 1):
            self.request(client, "status")
            self.request(host, "status")
            self.assertEqual(self.h.get("overview")["revision"], plan["revision"])
            self.assertTrue(self.h.api("batch", commit)["ok"])
        pending = self.join("replace-host", "target")
        commit, _ = self.preview(self.plan("approve", [pending], clients=[client], targets=[]))
        with self.server.app.app_context(), self.server.db() as con:
            con.execute("UPDATE devices SET host_key=? WHERE id=?", (public(), pending))
        self.denied(commit, (409,))
        self.assertEqual(self.rows()[pending]["status"], "pending")

    def test_duplicate_names_in_one_approval_do_not_partially_activate(self):
        same = [self.join("duplicate"), self.join("duplicate", "target")]
        self.denied(dict(self.plan("approve", same, targets=[], clients=[]), preview=True), (409,))
        self.assertEqual({row["status"] for row in self.rows().values()}, {"pending"})

    def test_application_expires_between_preview_and_commit(self):
        ident = self.join("aging")
        creation = self.rows()[ident]["created"]
        with patch.object(self.server, "now", return_value=creation + 86399):
            self.h.ceremony()
            commit, _ = self.preview(self.plan("approve", [ident], targets=[], clients=[]))
        with patch.object(self.server, "now", return_value=creation + 86401):
            self.denied(commit, (409,))
            self.assertNotIn(ident, self.rows())
            self.assertEqual(self.request(ident, "status")["status"], "pending")
            self.assertNotIn(ident, self.rows())
            fixture.cli.request(self.devices[ident], self.devices[ident]["join"])
            self.assertIn(ident, self.rows())
            self.denied(commit, (409,))

    def test_hundred_item_boundary(self):
        ids = [self.join(f"candidate-{n}") for n in range(101)]
        self.denied(dict(self.plan("reject", ids), preview=True), (400,))
        accepted = self.apply("reject", ids[:100])
        self.assertEqual(set(accepted["changed"]), set(ids[:100]))
        self.assertEqual(self.rows()[ids[-1]]["status"], "pending")

    def test_one_use_even_when_no_changes(self):
        client, host = self.active("client", "target")
        self.access([client], [host])
        plan = self.plan("access", [client], direction="outgoing", operation="add", peers=[host])
        commit, preview = self.preview(plan)
        self.assertEqual((preview["added"], preview["removed"], preview["changed"]), ([], [], []))
        self.assertTrue(self.h.api("batch", commit)["ok"])
        self.assertEqual(self.h.get("overview")["revision"], plan["revision"])
        self.denied(commit, (409,))

    def test_legacy_endpoints_honor_changed_roles(self):
        client, host = self.active("both", "target")
        self.apply("role", [client], mode="target")
        self.denied({"previous": [], "targets": [host]}, path=f"devices/{client}/access")
        new = self.join("new-target", "target")
        self.denied({"clients": [client]}, path=f"devices/{new}/approve")
        self.apply("role", [client], mode="client")
        self.apply("role", [host], mode="off")
        self.denied({"previous": [], "targets": [host]}, path=f"devices/{client}/access")
        peer = self.join("new-client")
        self.denied({"targets": [host]}, path=f"devices/{peer}/approve")

    def test_request_limits_role_checks_and_invalid_peers(self):
        client, target = self.active("client", "target")
        pending = self.join("pending")
        base = self.plan("access", [client], direction="outgoing", operation="add", peers=[target])
        for changes in ({"ids": []}, {"ids": [client, client]}, {"ids": "bad"}, {"ids": [None]},
                        {"ids": [f"{n:032x}" for n in range(101)]}, {"ids": [client, pending]},
                        {"ids": [client, target]}, {"peers": [target, pending]}, {"peers": [target, "f"*32]},
                        {"peers": [client]}, {"peers": [target, target]}, {"operation": "other"},
                        {"direction": "other"}):
            self.denied(dict(base, preview=True, **changes))
        self.denied(dict(self.plan("role", [pending], mode="off"), preview=True))
        self.denied(dict(self.plan("approve", [pending, client], targets=[], clients=[]), preview=True))
        self.denied(dict(self.plan("revoke", [client, pending]), preview=True))
        self.denied(base)

    def test_admin_csrf_and_origin_required_for_both_phases(self):
        pending = self.join("unconfirmed")
        plan = self.plan("reject", [pending])
        commit, _ = self.preview(plan)
        before = self.state()
        for body in (dict(plan, preview=True), commit):
            self.h.api("batch", body, 403, csrf=False)
            self.h.api("batch", body, 403, origin="https://other.example.org")
            response = self.h.device.post("/api/batch", base_url=fixture.ORIGIN, json=body,
                                          headers={"Origin": fixture.ORIGIN, "X-CSRF-Token": self.h.csrf})
            self.assertEqual(response.status_code, 401)
        self.assertEqual(before, self.state())

    def test_mid_batch_storage_failure_rolls_back_every_change(self):
        ids = [self.join("first"), self.join("second")]
        commit, _ = self.preview(self.plan("reject", ids))
        # Exercise rollback after one real status change in the disposable SQLite file.
        with self.server.app.app_context(), self.server.db() as con:
            con.execute("""CREATE TRIGGER simulated_storage_failure BEFORE UPDATE OF status ON devices
                           WHEN NEW.status='rejected' AND EXISTS(SELECT 1 FROM devices WHERE status='rejected')
                           BEGIN SELECT RAISE(ABORT, 'simulated failure'); END""")
        with patch.object(self.server.app.logger, "error"):
            self.denied(commit, (409, 500))
        self.assertEqual({row["status"] for row in self.rows().values()}, {"pending"})


if __name__ == "__main__":
    unittest.main()
