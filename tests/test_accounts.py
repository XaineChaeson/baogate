"""Offline SSH account authorization tests with signed requests and a disposable CA."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(ROOT), str(ROOT / "tests"), *sys.path]):
    import test_batch as batch


fixture = batch.fixture


class Accounts(unittest.TestCase):
    def setUp(self):
        self.b = batch.Batch()
        self.addCleanup(self.b.doCleanups)
        self.b.setUp()
        self.h = self.b.h
        self.server = self.b.server
        self.ca = fixture.cli.public(self.h.ca.public_key())

    def state(self):
        return self.b.state()

    def plan(self, target, action, **fields):
        return dict(revision=self.h.get("overview")["revision"], target=target, action=action, **fields)

    def denied(self, plan, statuses=(400, 409), path="accounts"):
        before = self.state()
        reply = self.h.browser.post("/api/" + path, base_url=fixture.ORIGIN, json=plan,
                                    headers={"Origin": fixture.ORIGIN, "X-CSRF-Token": self.h.csrf})
        self.assertIn(reply.status_code, statuses)
        self.assertEqual(self.state(), before, "Rejected action left partial changes")

    def change(self, target, action, **fields):
        plan = self.plan(target, action, **fields)
        self.assertIs(self.h.api("accounts", plan)["ok"], True)

    def register(self, target, user="deploy"):
        self.change(target, "register", user=user)
        account, = [row for row in self.b.rows()[target]["accounts"] if row["user"] == user]
        ident = account["id"]
        self.assertRegex(ident, r"^[0-9a-f]{32}$")
        self.assertNotEqual(ident, target)
        self.assertEqual(account["clients"], [])
        line = f'restrict,pty,cert-authority,principals="baogate-{ident}" {self.ca}'
        self.assertEqual(account["trust"].strip(), line)
        return ident

    def grant(self, target, account, *clients):
        self.change(target, "access", account=account, clients=list(clients))
        row, = [r for r in self.b.rows()[target]["accounts"] if r["id"] == account]
        self.assertCountEqual(row["clients"], clients)

    def directory(self, client):
        rows = self.b.request(client, "list")["targets"]
        self.assertEqual(len(rows), len({row["id"] for row in rows}))
        return {row["id"]: row for row in rows}

    def signed(self, client, target, account=None):
        ident = account or target
        self.h.target = {"id": ident}
        key = batch.public()
        fields = {"account": account} if account else {}
        response = self.b.request(client, "sign", target=target, public_key=key, **fields)
        principal = "baogate-" + ident
        self.h.issuer.sign.assert_called_with(principal, key, False)
        cert = fixture.fmt.load_ssh_public_identity(response["certificate"].encode())
        cert.verify_cert_signature()
        self.assertEqual(cert.valid_principals, [principal.encode()])
        self.assertEqual(fixture.cli.public(cert.public_key()), key)
        self.assertEqual(fixture.cli.public(cert.signature_key()), self.ca)

    def unsigned(self, client, target, **fields):
        previous = self.h.issuer.sign.call_count
        with self.assertRaisesRegex(fixture.cli.Error, r"HTTP (400|403)"):
            self.b.request(client, "sign", target=target, public_key=batch.public(), **fields)
        self.assertEqual(self.h.issuer.sign.call_count, previous)

    def test_account_only_hides_default_and_unrelated_accounts(self):
        a, b, host = self.b.active("client", "client", "target")
        self.assertEqual(self.b.rows()[host]["accounts"], [])
        account = self.register(host)
        other = self.register(host, "operator")
        self.assertEqual(self.directory(a), {})
        self.unsigned(a, host, account=account)
        self.grant(host, account, a)
        row = self.directory(a)[host]
        self.assertEqual([row[k] for k in ("user", "principal", "ca")], [None] * 3)
        self.assertEqual(row["accounts"], [dict(id=account, user="deploy", ca=self.ca,
                                               principal="baogate-" + account)])
        self.assertEqual(self.directory(b), {})
        self.assertEqual(self.b.rows()[a]["targets"], [])
        self.unsigned(a, host)
        self.unsigned(a, host, account=other)
        self.unsigned(b, host, account=account)
        self.signed(a, host, account)

    def test_default_and_extra_grants_are_independent(self):
        a, b, host = self.b.active("client", "client", "target")
        account = self.register(host)
        self.grant(host, account, a, b)
        self.assertEqual(self.b.access([a], [host])["account_removed"], [])
        row = self.directory(a)[host]
        self.assertEqual((row["user"], row["principal"], row["ca"]), ("baogate", "baogate-" + host, self.ca))
        self.assertEqual([r["id"] for r in row["accounts"]], [account])
        self.signed(a, host)
        self.signed(a, host, account)
        self.grant(host, account, b)
        self.assertEqual(self.directory(a)[host]["accounts"], [])
        self.unsigned(a, host, account=account)
        self.signed(a, host)
        self.signed(b, host, account)
        self.grant(host, account, a, b)
        self.assertEqual(self.b.access([a], [], "replace")["account_removed"], [])
        self.unsigned(a, host)
        self.signed(a, host, account)
        for previous, targets in (([], [host]), ([host], [])):
            self.h.api(f"devices/{a}/access", dict(previous=previous, targets=targets))
            self.signed(a, host, account)
        self.grant(host, account)
        self.assertEqual(self.directory(a), {})
        self.assertEqual(self.directory(b), {})

    def test_same_user_on_two_hosts_and_removal_do_not_reuse_authority(self):
        a, first, second = self.b.active("client", "target", "target")
        one, two = self.register(first), self.register(second)
        self.assertNotEqual(one, two)
        self.b.access([a], [first, second])
        self.grant(first, one, a)
        self.grant(second, two, a)
        self.unsigned(a, first, account=two)
        self.unsigned(a, second, account=one)
        self.unsigned(a, first, account="0" * 32)
        self.denied(self.plan(first, "access", account=two, clients=[]))
        self.denied(self.plan(second, "remove", account=one))
        self.change(first, "remove", account=one)
        self.assertEqual(self.b.rows()[first]["accounts"], [])
        self.assertEqual(self.state()["account_grants"], [(a, two)])
        self.assertNotEqual(self.register(first), one)
        self.assertEqual(self.directory(a)[first]["accounts"], [])
        self.unsigned(a, first, account=one)
        self.signed(a, first)
        self.signed(a, second, two)

    def test_extra_on_imported_host_uses_new_ca_only(self):
        a, = self.b.active("client")
        host, old = "d" * 32, batch.public()
        with self.server.app.app_context(), self.server.db() as con:
            con.execute("""INSERT INTO devices(id,name,mode,platform,status,address,port,host_key,
                        principal,user,ca,imported,created) VALUES
                        (?, 'legacy','target','Linux','active','192.0.2.180',22,?,
                         'previous-legacy','operator',?,1,?)""", (host, batch.public(), old, self.server.now()))
        self.denied(self.plan(host, "register", user="operator"))
        account = self.register(host)
        self.b.access([a], [host])
        self.grant(host, account, a)
        row = self.directory(a)[host]
        self.assertEqual((row["user"], row["principal"], row["ca"]), ("operator", "previous-legacy", old))
        self.assertEqual(row["accounts"][0]["ca"], self.ca)
        self.signed(a, host, account)

    def test_admin_session_csrf_origin_and_revision_required(self):
        a, host = self.b.active("client", "target")
        plan = self.plan(host, "register", user="operator")
        before = self.state()
        self.h.api("accounts", plan, status=403, csrf=False)
        self.h.api("accounts", plan, status=403, origin="https://other.example.org")
        reply = self.h.device.post("/api/accounts", base_url=fixture.ORIGIN, json=plan,
                                   headers={"Origin": fixture.ORIGIN, "X-CSRF-Token": self.h.csrf})
        self.assertEqual(reply.status_code, 401)
        self.assertEqual(before, self.state())
        self.denied({k: v for k, v in plan.items() if k != "revision"})
        account = self.register(host)
        self.denied(plan, (409,))
        remove = self.plan(host, "remove", account=account)
        commit, _ = self.b.preview(self.b.plan("revoke", [a]))
        self.grant(host, account, a)
        self.denied(remove, (409,))
        self.denied(commit, (409,), path="batch")
        replace = self.plan(host, "access", account=account, clients=[])
        self.b.access([a], [host])
        self.denied(replace, (409,))

    def test_invalid_accounts_and_ineligible_endpoints_fail_atomically(self):
        a, receiver, host, off, revoked = self.b.active("client", "target", "both", "both", "both")
        self.b.apply("role", [off], mode="off")
        self.b.apply("revoke", [revoked])
        installing = self.b.join("installing", "both")
        self.b.apply("approve", [installing], clients=[], targets=[])
        pending = self.b.join("pending", "both")
        unavailable = [off, revoked, pending, installing, "0" * 32]
        for target in [a, *unavailable]:
            with self.subTest(target=target):
                self.denied(self.plan(target, "register", user="deploy"))
        account = self.register(host)
        for user in ("deploy", "baogate", "", "-bad", "a:b", "a b", "2bad", "../foo", "ops.team",
                     "test\n", "x" * 33, None, 123, ["user"]):
            with self.subTest(user=user):
                self.denied(self.plan(host, "register", user=user))
        self.grant(host, account, a)
        for values in ([a, a], [receiver], [host], *([a, v] for v in unavailable), a, None, [{}]):
            with self.subTest(values=values):
                self.denied(self.plan(host, "access", account=account, clients=values))
        self.b.apply("role", [host], mode="client")
        self.denied(self.plan(host, "access", account=account, clients=[a]))
        self.denied(self.plan(host, "register", user="other"))
        self.assertEqual(self.state()["account_grants"], [])

    def test_root_and_mixed_case_names_need_explicit_separate_grants(self):
        a, host = self.b.active("client", "target")
        root = self.register(host, "root")
        operator = self.register(host, "Ops_Team")
        self.assertEqual(self.directory(a), {})
        self.unsigned(a, host, account=root)
        self.grant(host, operator, a)
        self.assertEqual([r["user"] for r in self.directory(a)[host]["accounts"]], ["Ops_Team"])
        self.signed(a, host, operator)
        self.unsigned(a, host, account=root)
        self.grant(host, root, a)
        self.signed(a, host, root)
        self.grant(host, root)
        self.unsigned(a, host, account=root)
        self.signed(a, host, operator)

    def test_role_changes_remove_only_the_disabled_direction(self):
        a, host, third = self.b.active("both", "both", "both")
        one, two = self.register(a), self.register(host)
        self.grant(a, one, host, third)
        self.grant(host, two, a, third)
        self.b.access([a], [host])
        before = self.state()
        commit, preview = self.b.preview(self.b.plan("role", [a], mode="target"))
        self.assertEqual(self.state(), before)
        self.assertEqual(preview["removed"], [[a, host]])
        self.assertEqual(preview["account_removed"], [[a, host, "deploy"]])
        self.h.api("batch", commit)
        self.assertCountEqual(self.state()["account_grants"], [(host, one), (third, one), (third, two)])
        self.signed(host, a, one)
        self.unsigned(a, host, account=two)
        self.b.apply("role", [a], mode="both")
        self.unsigned(a, host, account=two)
        preview = self.b.apply("role", [a], mode="client")
        self.assertCountEqual(preview["account_removed"], [[host, a, "deploy"], [third, a, "deploy"]])
        self.assertEqual(self.state()["account_grants"], [(third, two)])
        self.b.apply("role", [a], mode="both")
        self.unsigned(host, a, account=one)
        self.signed(third, host, two)

    def test_revoke_removes_all_related_grants_including_legacy_api(self):
        a, host, third = self.b.active("both", "both", "both")
        one, two, extra = self.register(a), self.register(host), self.register(host, "operator")
        self.grant(a, one, host)
        self.grant(host, two, a, third)
        self.grant(host, extra, a, third)
        preview = self.b.apply("revoke", [a])
        self.assertCountEqual(preview["account_removed"],
                              [[host, a, "deploy"], [a, host, "deploy"], [a, host, "operator"]])
        self.assertCountEqual(self.state()["account_grants"], [(third, two), (third, extra)])
        self.unsigned(a, host, account=two)
        self.unsigned(host, a, account=one)
        self.signed(third, host, two)
        self.h.api(f"devices/{host}/revoke")
        self.assertEqual(self.state()["account_grants"], [])
        self.assertEqual(self.directory(third), {})
        self.unsigned(third, host, account=extra)

    def test_pause_preserves_both_directions_and_resume_restores_signing(self):
        a, host = self.b.active("both", "both")
        one, two = self.register(a), self.register(host)
        self.grant(a, one, host)
        self.grant(host, two, a)
        self.b.access([a], [host])
        before = self.state()["account_grants"]
        preview = self.b.apply("role", [a], mode="off")
        self.assertEqual((preview["removed"], preview["account_removed"]), ([], []))
        self.assertEqual(self.state()["account_grants"], before)
        self.assertEqual(self.directory(host), {})
        self.unsigned(a, host, account=two)
        self.unsigned(a, host)
        self.unsigned(host, a, account=one)
        self.b.apply("role", [a], mode="resume")
        self.signed(a, host)
        self.signed(a, host, two)
        self.signed(host, a, one)

    def test_paused_client_can_be_retained_or_removed_but_never_added(self):
        a, b, c, host = self.b.active("client", "client", "client", "target")
        account = self.register(host)
        other = self.register(host, "operator")
        self.grant(host, account, a, b)
        self.b.apply("role", [a], mode="off")
        self.grant(host, account, a, c)
        self.denied(self.plan(host, "access", account=other, clients=[a, b]))
        self.unsigned(a, host, account=account)
        self.unsigned(b, host, account=account)
        self.signed(c, host, account)
        self.grant(host, account, c)
        self.denied(self.plan(host, "access", account=account, clients=[a, c]))
        self.b.apply("role", [a], mode="resume")
        self.assertEqual(self.directory(a), {})
        self.unsigned(a, host, account=account)
        self.signed(c, host, account)

    def test_paused_target_allows_only_reducing_existing_access(self):
        a, b, c, host = self.b.active("client", "client", "client", "target")
        account = self.register(host)
        self.grant(host, account, a, b)
        self.b.apply("role", [host], mode="off")
        self.denied(self.plan(host, "register", user="other"))
        self.denied(self.plan(host, "access", account=account, clients=[b, c]))
        self.grant(host, account, b)
        self.unsigned(b, host, account=account)
        self.b.apply("role", [host], mode="resume")
        self.unsigned(a, host, account=account)
        self.signed(b, host, account)

    def test_revoking_paused_device_clears_all_extra_grants(self):
        a, host = self.b.active("both", "both")
        one, two = self.register(a), self.register(host)
        self.grant(a, one, host)
        self.grant(host, two, a)
        self.b.apply("role", [a], mode="off")
        preview = self.b.apply("revoke", [a])
        self.assertCountEqual(preview["account_removed"], [[a, host, "deploy"], [host, a, "deploy"]])
        self.assertFalse(self.state()["account_grants"])
        self.unsigned(a, host, account=two)
        self.unsigned(host, a, account=one)

    def test_attachment_preserves_extra_accounts_on_active_and_paused_hosts(self):
        laptop, = self.b.active("client")
        hosts = [self.b.imported(n) for n in (180, 181)]
        accounts = [self.register(host) for host, _, _ in hosts]
        for (host, _, _), ident in zip(hosts, accounts):
            self.grant(host, ident, laptop)
        self.b.apply("role", [hosts[1][0]], mode="off")
        pending = [self.b.join(name, attach=key) for _, name, key in hosts]
        before = self.state()
        self.b.apply("approve", pending, targets=[], clients=[])
        after = self.state()
        for table in ("ssh_accounts", "account_grants"):
            self.assertEqual(before[table], after[table])
        self.signed(laptop, hosts[0][0], accounts[0])
        self.unsigned(laptop, hosts[1][0], account=accounts[1])
        self.b.apply("role", [hosts[1][0]], mode="resume")
        self.signed(laptop, hosts[1][0], accounts[1])

    def test_failed_replacement_and_batch_changes_roll_back(self):
        a, b, host = self.b.active("client", "client", "target")
        account = self.register(host)
        self.grant(host, account, a)
        self.b.access([a], [host])
        with self.server.app.app_context(), self.server.db() as con:
            con.execute("""CREATE TRIGGER fail_grant BEFORE INSERT ON account_grants
                           BEGIN SELECT RAISE(ABORT, 'simulated storage failure'); END""")
        with patch.object(self.server.app.logger, "error"):
            self.denied(self.plan(host, "access", account=account, clients=[b]), (409, 500))
        commit, _ = self.b.preview(self.b.plan("role", [a], mode="off"))
        with self.server.app.app_context(), self.server.db() as con:
            con.execute("""CREATE TRIGGER fail_audit BEFORE INSERT ON events
                           BEGIN SELECT RAISE(ABORT, 'simulated storage failure'); END""")
        with patch.object(self.server.app.logger, "error"):
            self.denied(commit, (409, 500), path="batch")
        self.assertEqual(self.state()["account_grants"], [(a, account)])
        self.assertEqual(self.b.edges(), {(a, host)})

    def test_join_explicit_user_is_bound_to_the_device_and_default_grant(self):
        a, = self.b.active("client")
        for mode, user in (("target", "root"), ("both", "Operator")):
            body = dict(op="join", name="special-" + mode, mode=mode, platform="Linux", user=user,
                        address=f"192.0.2.{len(self.b.devices)+1}", port=22, host_key=batch.public())
            config = dict(server=fixture.ORIGIN, join=body, **fixture.cli.identity())
            host = config["id"] = fixture.cli.request(config, body)["id"]
            self.b.devices[host] = config
            self.assertEqual(self.b.rows()[host]["ssh_user"], user)
            self.assertEqual(fixture.cli.request(config, body)["id"], host)
            with self.assertRaisesRegex(fixture.cli.Error, "409"):
                fixture.cli.request(config, dict(body, user="other"))
            self.b.apply("approve", [host], clients=[a], targets=[])
            trust = self.b.request(host, "status")["trust"]
            self.assertEqual(trust, dict(ca=self.ca, user=user, principal="baogate-" + host))
            self.b.request(host, "installed")
            self.assertEqual(self.directory(a)[host]["user"], user)
            self.denied(self.plan(host, "register", user=user))
            self.signed(a, host)

    def test_join_rejects_unsafe_or_inapplicable_user(self):
        for mode, user in (("target", "-root"), ("both", "Admin:all"), ("target", " bad"), ("both", "a.b"),
                           ("target", "dev\n"), ("target", ["user"]), ("client", "operator")):
            with self.subTest(mode=mode, user=user):
                body = dict(op="join", name="unsuitable", mode=mode, platform="Linux", user=user)
                if mode != "client":
                    body.update(address="192.0.2.1", port=22, host_key=batch.public())
                config = dict(server=fixture.ORIGIN, join=body, **fixture.cli.identity())
                with self.assertRaisesRegex(fixture.cli.Error, "400"):
                    fixture.cli.request(config, body)
                self.assertEqual(self.b.rows(), {})


if __name__ == "__main__":
    unittest.main()
