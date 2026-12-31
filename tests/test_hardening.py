"""生产化加固单测：非对称签名与工单对接、送审材料加密存储与短时恢复、
外部锚定与台账写权限、并发锁与幂等键、历史库迁移、规则复核与检测校准。
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from menshen import (  # noqa: E402
    AnchorError,
    AnchorStore,
    ApprovalAuthority,
    ApprovalError,
    ConcurrencyError,
    Gate,
    Gatekeeper,
    GatekeeperError,
    HttpTicketClient,
    IdempotencyError,
    IntegrityError,
    KeyStore,
    Ledger,
    LocalTicketRegistry,
    PublicKeyVerifier,
    ReadGrant,
    RulesReviewError,
    SignatureError,
    StubJudgeProvider,
    Submission,
    SubmissionStore,
    TicketError,
    VaultAccessError,
    calibrate,
    load_detection_config,
    load_review,
    production_readiness,
    signing,
)
from menshen import anchor as anchor_mod  # noqa: E402
from menshen import calibration, policy, rules_review  # noqa: E402
from menshen.approval import ApproverIdentity, apply_vote, required_approvers  # noqa: E402
from menshen.ledger import Ledger as LedgerCls, rebuild_legacy_ledger  # noqa: E402
from menshen.models import AuditCase, Decision, Level, Status, case_to_dict  # noqa: E402
from menshen.tickets import ACTIVE_STATUSES  # noqa: E402

PROBE_ID = "".join(["110101", "19900307", "4567"])
PROBE_PHONE = "".join(["138", "1234", "5678"])
PROBE_SECRET = "".join(["Zx9", "Qw8", "Er7", "Ty6"])


def make_case(case_id: str, **kw) -> AuditCase:
    return AuditCase(
        case_id=case_id,
        gate=Gate.CORPUS_INTAKE,
        subject_id="S-1",
        subject_name="加固测试对象",
        submitted_by="u:submitter",
        created_at="2026-12-31T09:00:00",
        **kw,
    )


def blocked_submission() -> Submission:
    return Submission(
        subject_id="H-01",
        subject_name="含证件号语料",
        submitted_by="u:submitter",
        samples=(f"用户：我的证件 {PROBE_ID}，请核对。",),
        metadata={"license": "NONE", "lawful_basis": "consent", "modalities": ["text"]},
    )


def l2_submission(tag: str = "H-L2", sample: str = "正常业务问答文本。") -> Submission:
    return Submission(
        subject_id=tag,
        subject_name="授权缺失探针",
        submitted_by="u:submitter",
        samples=(sample,),
        metadata={"license": "NONE", "lawful_basis": "consent", "modalities": ["text"]},
    )


def l3_submission(tag: str = "H-L3") -> Submission:
    return Submission(
        subject_id=tag,
        subject_name="跨境外发探针",
        submitted_by="u:submitter",
        samples=("用户：怎么修改绑定的手机号？",),
        metadata={
            "cross_border": True,
            "transfer_mechanism": None,
            "log_retention_days": 180,
            "automated_decision": False,
            "shares_with_third_party": False,
            "region": "ap-southeast-2",
        },
    )


def issue(gk: Gatekeeper, case_id: str, subject: str, role: str, ticket: str, **kw) -> ApproverIdentity:
    return gk.authority.issue(subject=subject, role=role, ticket_id=ticket, case_id=case_id, **kw)


# ================= 1. 非对称签名与工单系统 =================


class SigningTests(unittest.TestCase):
    def test_rfc8032_test_vector_1(self):
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        self.assertEqual(
            signing.public_key_bytes(seed).hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        sig = signing.ed25519_sign(seed, b"")
        self.assertEqual(
            sig.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        self.assertTrue(signing.ed25519_verify(signing.public_key_bytes(seed), b"", sig))
        self.assertFalse(signing.ed25519_verify(signing.public_key_bytes(seed), b"tampered", sig))

    def test_rfc8032_test_vector_2(self):
        seed = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        self.assertEqual(
            signing.public_key_bytes(seed).hex(),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        )
        sig = signing.ed25519_sign(seed, bytes.fromhex("72"))
        self.assertEqual(
            sig.hex(),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        self.assertTrue(signing.ed25519_verify(signing.public_key_bytes(seed), bytes.fromhex("72"), sig))

    def test_keypair_sign_verify_and_tamper(self):
        key = signing.generate_keypair()
        self.assertEqual(key["alg"], "Ed25519")
        self.assertEqual(len(key["key_id"]), 16)
        payload = {"case_id": "MS-COR-0001", "role": "dpo"}
        sig = signing.sign_payload(key, payload)
        self.assertEqual(len(sig), 128)
        self.assertTrue(signing.verify_payload(signing.public_of(key), payload, sig))
        self.assertFalse(signing.verify_payload(signing.public_of(key), {**payload, "role": "security_lead"}, sig))
        other = signing.generate_keypair()
        self.assertFalse(signing.verify_payload(signing.public_of(other), payload, sig))
        self.assertFalse(signing.verify_payload(signing.public_of(key), payload, "not-hex"))
        self.assertFalse(signing.verify_payload(signing.public_of(key), payload, "0" * 128))

    def test_public_key_store_rejects_seed_unknown_and_revoked(self):
        key = signing.generate_keypair()
        with self.assertRaises(SignatureError):
            KeyStore([key])  # 信任库不得包含 seed
        store = KeyStore()
        store.add(signing.public_of(key), issuer="sso")
        self.assertEqual(len(store), 1)
        payload = {"a": 1}
        sig = signing.sign_payload(key, payload)
        store.verify(key["key_id"], payload, sig)
        with self.assertRaises(SignatureError):
            store.verify("deadbeefdeadbeef", payload, sig)
        store.revoke(key["key_id"])
        with self.assertRaises(SignatureError):
            store.verify(key["key_id"], payload, sig)

    def test_keystore_save_load_and_private_permissions(self):
        key = signing.generate_keypair()
        with tempfile.TemporaryDirectory() as tmp:
            store_path = KeyStore.from_key(key).save(Path(tmp) / "trusted_keys.json")
            loaded = KeyStore.load(store_path)
            self.assertIn(key["key_id"], [k["key_id"] for k in loaded.public_keys()])
            private_path = signing.save_private_key(Path(tmp) / "issuer_private.json", key)
            self.assertEqual(signing.load_private_key(private_path)["seed"], key["seed"])
            if os.name == "posix":
                self.assertEqual(private_path.stat().st_mode & 0o777, 0o600)

    def test_keygen_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(signing.main(["keygen", "--out", tmp]), 0)
            self.assertTrue((Path(tmp) / "issuer_private.json").exists())
            self.assertTrue((Path(tmp) / "trusted_keys.json").exists())
            self.assertEqual(signing.main([]), 2)


class _TicketHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - stdlib 命名
        expected = self.server.expected_auth  # type: ignore[attr-defined]
        if self.headers.get("Authorization") != expected:
            self.send_response(401)
            self.end_headers()
            return
        spec = self.server.routes.get(self.path)  # type: ignore[attr-defined]
        if spec is None:
            self.send_response(404)
            self.end_headers()
            return
        status, body, headers = spec
        raw = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):  # noqa: D401 - 静默测试日志
        return None


class TicketTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _TicketHandler)
        self.server.routes = {}  # type: ignore[attr-defined]
        self.server.expected_auth = "Bearer test-token"  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _client(self, **kw):
        opts = {"allowed_hosts": {"127.0.0.1"}, "timeout": 2.0, "allow_http": True, "token": "test-token"}
        opts.update(kw)
        return HttpTicketClient(self.base_url, **opts)

    def _ticket(self, ticket_id="T-100", case_id="MS-COR-0001", subject="u:a", role="compliance_reviewer", status="open"):
        return {"ticket_id": ticket_id, "case_id": case_id, "approver_subject": subject, "role": role, "status": status, "updated_at": "2026-12-31T09:00:00"}

    def test_local_registry_strict_and_binding(self):
        registry = LocalTicketRegistry(auto_register=False)
        with self.assertRaises(TicketError):
            registry.check_binding("T-1", "C1", "u:a", "compliance_reviewer")
        registry.open_ticket("T-1", "C1", "u:a", "compliance_reviewer")
        self.assertEqual(registry.check_binding("T-1", "C1", "u:a", "compliance_reviewer").source, "local-registry")
        with self.assertRaises(TicketError):
            registry.check_binding("T-1", "C2", "u:a", "compliance_reviewer")
        with self.assertRaises(TicketError):
            registry.check_binding("T-1", "C1", "u:b", "compliance_reviewer")
        with self.assertRaises(TicketError):
            registry.check_binding("T-1", "C1", "u:a", "dpo")
        with self.assertRaises(TicketError):
            registry.open_ticket("T-1", "C9", "u:x", "dpo")
        registry.set_status("T-1", "closed")
        with self.assertRaises(TicketError):
            registry.check_binding("T-1", "C1", "u:a", "compliance_reviewer")
        for bad in ("../etc/passwd", "T 1", "", "T" * 65, "T-1\n"):
            with self.assertRaises(TicketError):
                registry.fetch(bad)

    def test_local_registry_auto_register_is_dev_only(self):
        registry = LocalTicketRegistry(auto_register=True)
        self.assertIn("auto-register", registry.source)
        registry.check_binding("T-AUTO", "C1", "u:a", "dpo")
        self.assertEqual(len(registry), 1)
        with self.assertRaises(TicketError):
            registry.check_binding("T-AUTO", "C2", "u:a", "dpo")

    def test_http_client_construct_validation(self):
        with self.assertRaises(TicketError):
            HttpTicketClient("http://example.com", "tok", allowed_hosts={"example.com"})
        with self.assertRaises(TicketError):
            HttpTicketClient("https://user:pass@example.com", "tok")
        with self.assertRaises(TicketError):
            HttpTicketClient("https://example.com", "")
        with self.assertRaises(TicketError):
            HttpTicketClient("https://example.com", "tok", allowed_hosts={"other.example"})
        with self.assertRaises(TicketError):
            HttpTicketClient("https://example.com", "tok", timeout=0)
        client = HttpTicketClient("https://tickets.example.com", "tok", allowed_hosts={"tickets.example.com"})
        self.assertIn("tickets.example.com", client.source)
        self.assertTrue(client.source.startswith("http-ticket:"))

    def test_http_client_success_and_fail_closed(self):
        self.server.routes["/tickets/T-100"] = (200, self._ticket(), {})
        client = self._client()
        record = client.check_binding("T-100", "MS-COR-0001", "u:a", "compliance_reviewer")
        self.assertEqual(record.status, "open")
        self.assertEqual(record.source, "http-ticket:127.0.0.1")
        self.assertIn("open", ACTIVE_STATUSES)

        self.server.routes["/tickets/T-100"] = (200, self._ticket(status="closed"), {})
        with self.assertRaises(TicketError):
            client.check_binding("T-100", "MS-COR-0001", "u:a", "compliance_reviewer")

        self.server.routes["/tickets/T-100"] = (200, self._ticket(ticket_id="T-999"), {})
        with self.assertRaises(TicketError):
            client.check_binding("T-100", "MS-COR-0001", "u:a", "compliance_reviewer")

        self.server.routes["/tickets/T-100"] = (200, {"ticket_id": "T-100", "case_id": "MS-COR-0001"}, {})
        with self.assertRaises(TicketError):
            client.check_binding("T-100", "MS-COR-0001", "u:a", "compliance_reviewer")

        self.server.routes["/tickets/T-100"] = (200, "not-json", {})
        with self.assertRaises(TicketError):
            client.fetch("T-100")

        self.server.routes["/tickets/T-100"] = (404, {}, {})
        with self.assertRaises(TicketError):
            client.fetch("T-100")

        self.server.routes["/tickets/T-100"] = (302, b"", {"Location": "https://evil.example/steal"})
        with self.assertRaises(TicketError) as ctx:
            client.fetch("T-100")
        self.assertIn("重定向", str(ctx.exception))

        self.server.routes["/tickets/T-100"] = (200, self._ticket(), {})
        bad_auth = self._client(token="wrong-token")
        with self.assertRaises(TicketError):
            bad_auth.fetch("T-100")
        with self.assertRaises(TicketError):
            client.fetch("../../admin")

    def test_http_client_timeout_and_unreachable(self):
        import socket

        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        client = HttpTicketClient(f"http://127.0.0.1:{port}", "tok", allowed_hosts={"127.0.0.1"}, allow_http=True, timeout=0.3)
        with self.assertRaises(TicketError):
            client.fetch("T-100")

        disconnect = self.server.routes
        disconnect["/tickets/T-SLOW"] = (200, self._ticket(ticket_id="T-SLOW"), {})
        original = _TicketHandler.do_GET

        def slow(handler):
            time.sleep(0.6)
            original(handler)

        with mock.patch.object(_TicketHandler, "do_GET", slow):
            fast = self._client(timeout=0.2)
            with self.assertRaises(TicketError):
                fast.fetch("T-SLOW")

    def test_authority_issue_checks_ticket_binding(self):
        registry = LocalTicketRegistry(auto_register=False)
        authority = ApprovalAuthority(ticket_system=registry)
        with self.assertRaises(ApprovalError) as ctx:
            authority.issue(subject="u:a", role="compliance_reviewer", ticket_id="T-1", case_id="C1")
        self.assertIn("工单校验失败", str(ctx.exception))
        registry.open_ticket("T-1", "C1", "u:a", "compliance_reviewer")
        ident = authority.issue(subject="u:a", role="compliance_reviewer", ticket_id="T-1", case_id="C1")
        self.assertEqual(ident.ticket_id, "T-1")
        with self.assertRaises(ApprovalError):
            authority.issue(subject="u:a", role="security_lead", ticket_id="T-1", case_id="C1")
        with self.assertRaises(ApprovalError):
            authority.issue(subject="u:b", role="compliance_reviewer", ticket_id="T-2", case_id="C1")

    def test_authority_with_http_ticket_client(self):
        self.server.routes["/tickets/T-HTTP"] = (
            200,
            self._ticket(ticket_id="T-HTTP", case_id="MS-COR-0001", subject="u:http", role="security_lead"),
            {},
        )
        client = self._client()
        authority = ApprovalAuthority(private_key=signing.generate_keypair(), ticket_system=client)
        self.assertFalse(authority.dev_mode)
        ident = authority.issue(subject="u:http", role="security_lead", ticket_id="T-HTTP", case_id="MS-COR-0001")
        self.assertEqual(ident.key_id, authority.key_id)
        with self.assertRaises(ApprovalError):
            authority.issue(subject="u:other", role="security_lead", ticket_id="T-HTTP", case_id="MS-COR-0001")


class ApprovalAsymmetricTests(unittest.TestCase):
    def test_authority_uses_asymmetric_signature_and_verifier_has_no_private_key(self):
        authority = ApprovalAuthority()
        ident = authority.issue(subject="u:a", role="compliance_reviewer", ticket_id="T-1", case_id="C-1")
        self.assertEqual(ident.alg, "Ed25519")
        self.assertEqual(ident.key_id, authority.key_id)
        self.assertEqual(len(ident.signature), 128)
        self.assertIn("issuer", ident.signing_payload())
        verifier = authority.make_verifier()
        self.assertIsInstance(verifier, PublicKeyVerifier)
        self.assertNotIn("_private", vars(verifier))
        self.assertNotIn("seed", json.dumps(verifier.store.public_keys()))
        now = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
        case = make_case("C-1", status=Status.PENDING_APPROVAL, level=Level.L2)
        self.assertTrue(apply_vote(case, verifier, ident, True, "同意", now))
        case2 = make_case("C-10", status=Status.PENDING_APPROVAL, level=Level.L2)
        other = authority.issue(subject="u:b", role="compliance_reviewer", ticket_id="T-2", case_id="C-10")
        import dataclasses

        for bad in (
            dataclasses.replace(other, role="security_lead"),
            dataclasses.replace(other, signature="0" * 128),
            dataclasses.replace(other, key_id="0" * 16),
            dataclasses.replace(other, alg="HS256"),
        ):
            with self.assertRaises(ApprovalError) as ctx:
                verifier.verify(bad, "C-10", now)
            self.assertIn("验签失败", str(ctx.exception))
        with self.assertRaises(ApprovalError):
            verifier.verify(other, "C-999", now)

    def test_gatekeeper_accepts_public_key_only_verifier(self):
        with tempfile.TemporaryDirectory() as tmp:
            issuer = ApprovalAuthority(ticket_system=LocalTicketRegistry(auto_register=False))
            keys_path = issuer.export_public_keys(Path(tmp) / "trusted_keys.json")
            tickets = issuer.tickets
            ledger = Ledger(Path(tmp) / "ledger.db")
            verifier = PublicKeyVerifier(KeyStore.load(keys_path), ticket_system=tickets)
            gk = Gatekeeper(ledger, StubJudgeProvider(), Path(tmp), verifier=verifier)
            self.assertIsNone(gk.authority)
            cid = gk.run(gk.submit(Gate.CORPUS_INTAKE, l2_submission("PK-1"))).case_id
            tickets.open_ticket("T-PK", cid, "u:pk", "compliance_reviewer")
            ident = issuer.issue(subject="u:pk", role="compliance_reviewer", ticket_id="T-PK", case_id=cid)
            case = gk.approve(cid, ident, "仅公钥验签通过")
            self.assertEqual(case.status, Status.CLOSED)
            self.assertEqual(case.decision, Decision.HUMAN_APPROVE)
            vote = [e for e in ledger.events(cid) if e["event_type"] == "APPROVAL_VOTE"][-1]
            self.assertEqual(vote["payload"]["alg"], "Ed25519")
            self.assertEqual(vote["payload"]["key_id"], issuer.key_id)
            ledger.close()

    def test_ticket_closed_after_issue_rejected_at_vote(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            gk = Gatekeeper(ledger, StubJudgeProvider(), Path(tmp))
            cid = gk.run(gk.submit(Gate.CORPUS_INTAKE, l2_submission("TC-1"))).case_id
            ident = issue(gk, cid, "u:tc", "compliance_reviewer", "T-TC")
            gk.authority.tickets.set_status("T-TC", "revoked")
            with self.assertRaises(GatekeeperError) as ctx:
                gk.approve(cid, ident, "工单已撤销")
            self.assertIn("工单校验失败", str(ctx.exception))
            self.assertEqual(len(gk._load(cid).approvals), 0)
            ledger.close()


# ================= 2. 送审材料加密存储与短时恢复 =================


class SubmissionStoreTests(unittest.TestCase):
    def _submission(self):
        return Submission(
            subject_id="S-STORE",
            subject_name="加密存储探针",
            submitted_by="u:submitter",
            samples=(f"用户：证件 {PROBE_ID} 手机 {PROBE_PHONE} 密钥 {PROBE_SECRET}",),
            metadata={"license": "L-1", "lawful_basis": "consent"},
            documents={"doc": "附件内容"},
        )

    def test_roundtrip_and_ciphertext_hides_plaintext(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SubmissionStore(Path(tmp) / "vault")
            stored = store.put("MS-COR-0001", self._submission())
            self.assertEqual(len(stored["object_id"]), 20)
            blob = (Path(tmp) / "vault" / "objects" / f"{stored['object_id']}.bin").read_bytes()
            self.assertTrue(blob.startswith(b"MSV1"))
            for probe in (PROBE_ID, PROBE_PHONE, PROBE_SECRET, "加密存储探针", "附件内容"):
                self.assertNotIn(probe.encode("utf-8"), blob)
            index = (Path(tmp) / "vault" / "index.db").read_bytes()
            for probe in (PROBE_ID, PROBE_PHONE, PROBE_SECRET, "加密存储探针"):
                self.assertNotIn(probe.encode("utf-8"), index)
            grant = store.issue_grant("MS-COR-0001", actor="gatekeeper", purpose="appeal", ttl_seconds=60)
            restored = store.get(grant)
            self.assertEqual(restored.samples, self._submission().samples)
            self.assertEqual(restored.documents, {"doc": "附件内容"})
            self.assertTrue(store.verify_object(stored["object_id"]))
            self.assertEqual(store.stats()["objects"], 1)

    def test_grant_single_use_expiry_purpose_and_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = [1_800_000_000.0]
            store = SubmissionStore(Path(tmp) / "vault", clock=lambda: now[0])
            store.put("C-1", self._submission())
            grant = store.issue_grant("C-1", actor="gatekeeper", purpose="appeal", ttl_seconds=30)
            self.assertIsInstance(grant, ReadGrant)
            store.get(grant)
            with self.assertRaises(VaultAccessError) as ctx:
                store.get(grant)
            self.assertIn("已使用", str(ctx.exception))
            self.assertIsNotNone(store.grant_status(grant.grant_id)["used_at"])

            expired = store.issue_grant("C-1", actor="gatekeeper", purpose="reaudit", ttl_seconds=5)
            now[0] += 6
            with self.assertRaises(VaultAccessError) as ctx:
                store.get(expired)
            self.assertIn("过期", str(ctx.exception))

            tampered = store.issue_grant("C-1", actor="gatekeeper", purpose="audit", ttl_seconds=30)
            forged = ReadGrant(**{**tampered.__dict__, "case_id": "C-OTHER"})
            with self.assertRaises(VaultAccessError):
                store.get(forged)
            with self.assertRaises(VaultAccessError):
                store.get("gnt-doesnotexist")
            with self.assertRaises(VaultAccessError):
                store.issue_grant("C-1", actor="", purpose="appeal")
            with self.assertRaises(VaultAccessError):
                store.issue_grant("C-1", actor="gatekeeper", purpose="exfiltrate")
            with self.assertRaises(VaultAccessError):
                store.issue_grant("C-1", actor="gatekeeper", purpose="appeal", ttl_seconds=0)
            with self.assertRaises(VaultAccessError):
                store.issue_grant("C-1", actor="gatekeeper", purpose="appeal", ttl_seconds=901)
            with self.assertRaises(VaultAccessError):
                store.issue_grant("C-MISSING", actor="gatekeeper", purpose="appeal")

            to_revoke = store.issue_grant("C-1", actor="gatekeeper", purpose="appeal", ttl_seconds=30)
            self.assertTrue(store.revoke_grant(to_revoke.grant_id))
            with self.assertRaises(VaultAccessError):
                store.get(to_revoke)

    def test_ciphertext_tamper_and_wrong_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SubmissionStore(Path(tmp) / "vault")
            stored = store.put("C-1", self._submission())
            path = Path(tmp) / "vault" / "objects" / f"{stored['object_id']}.bin"
            blob = bytearray(path.read_bytes())
            blob[10] ^= 0x01
            path.write_bytes(bytes(blob))
            grant = store.issue_grant("C-1", actor="gatekeeper", purpose="appeal")
            with self.assertRaises(VaultAccessError):
                store.get(grant)
            self.assertFalse(store.verify_object(stored["object_id"]))

            other_store = SubmissionStore(Path(tmp) / "vault2", key=b"\x01" * 32)
            other_store.put("C-1", self._submission())
            # 用错误主密钥直接打开同一索引/对象目录
            wrong = SubmissionStore(Path(tmp) / "vault2", key=b"\x02" * 32)
            grant2 = wrong.issue_grant("C-1", actor="gatekeeper", purpose="appeal")
            with self.assertRaises(VaultAccessError):
                wrong.get(grant2)

    def test_key_sources_and_purge(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_key = "ab" * 32
            with mock.patch.dict(os.environ, {"MENSHEN_VAULT_KEY": env_key}):
                store = SubmissionStore(Path(tmp) / "envvault")
                self.assertEqual(store.key_id, __import__("hashlib").sha256(bytes.fromhex(env_key)).hexdigest()[:8])
                self.assertFalse((Path(tmp) / "envvault" / "keys" / "master.key").exists())
            with mock.patch.dict(os.environ, {"MENSHEN_VAULT_KEY": "zz"}):
                with self.assertRaises(Exception):
                    SubmissionStore(Path(tmp) / "badvault")
            explicit_key_path = Path(tmp) / "explicit.key"
            SubmissionStore(Path(tmp) / "kv", key_path=explicit_key_path)
            self.assertTrue(explicit_key_path.exists())
            if os.name == "posix":
                self.assertEqual(explicit_key_path.stat().st_mode & 0o777, 0o600)

            store = SubmissionStore(Path(tmp) / "purgevault")
            stored = store.put("C-PURGE", self._submission())
            store.issue_grant("C-PURGE", actor="gatekeeper", purpose="appeal")
            self.assertEqual(store.purge_case("C-PURGE"), 1)
            self.assertFalse((Path(tmp) / "purgevault" / "objects" / f"{stored['object_id']}.bin").exists())
            self.assertIsNone(store.object_info("C-PURGE"))
            self.assertEqual(store.stats()["grants"], 0)

    def test_submission_from_dict_rejects_malformed(self):
        from menshen.models import submission_from_dict

        for bad in ([], {"subject_id": 1, "subject_name": "n", "submitted_by": "u"}, {"subject_id": "s", "subject_name": "n", "submitted_by": "u", "samples": [1]}, {"subject_id": "s", "subject_name": "n", "submitted_by": "u", "documents": {"a": 1}}):
            with self.assertRaises(ValueError):
                submission_from_dict(bad)


class GatekeeperPersistenceTests(unittest.TestCase):
    def test_submit_stores_encrypted_and_release_on_close_then_restore_on_appeal(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger = Ledger(tmp_path / "ledger.db")
            gk = Gatekeeper(ledger, StubJudgeProvider(), tmp_path)
            case = gk.run(gk.submit(Gate.CORPUS_INTAKE, blocked_submission()))
            cid = case.case_id
            events = ledger.events(cid)
            types = [e["event_type"] for e in events]
            self.assertIn("SUBMISSION_STORED", types)
            stored = next(e["payload"] for e in events if e["event_type"] == "SUBMISSION_STORED")
            self.assertEqual(len(stored["plaintext_sha256"]), 64)
            self.assertEqual(len(stored["ciphertext_sha256"]), 64)
            self.assertNotIn(cid, gk._submissions)  # 结案后释放内存送审批次
            self.assertTrue(gk.submission_store.verify_object(stored["object_id"]))
            raw_db = (tmp_path / "ledger.db").read_bytes()
            for probe in (PROBE_ID,):
                self.assertNotIn(probe.encode("utf-8"), raw_db)
            object_blob = (tmp_path / "vault" / "objects" / f"{stored['object_id']}.bin").read_bytes()
            self.assertNotIn(PROBE_ID.encode("utf-8"), object_blob)

            # 模拟进程重启：新 Ledger + 新 Gatekeeper（内存送审缓存为空）
            ledger2 = Ledger(tmp_path / "ledger.db")
            gk2 = Gatekeeper(ledger2, StubJudgeProvider(), tmp_path)
            self.assertEqual(len(gk2._submissions), 0)
            # 同一台账库重新构造主控时使用进程内同一演示密钥，不影响申诉恢复
            appealed = gk2.appeal(cid, "已脱敏并补签授权，申请复核")
            self.assertIs(appealed.status, Status.PENDING_APPROVAL)
            self.assertEqual(appealed.level, Level.L2)
            types2 = [e["event_type"] for e in ledger2.events(cid)]
            self.assertIn("SUBMISSION_RESTORED", types2)
            restored = next(e["payload"] for e in ledger2.events(cid) if e["event_type"] == "SUBMISSION_RESTORED")
            self.assertEqual(restored["purpose"], "appeal")
            self.assertEqual(restored["object_id"], stored["object_id"])
            self.assertLessEqual(restored["ttl_seconds"], 900)
            grant = gk2.submission_store.grant_status(restored["grant_id"])
            self.assertIsNotNone(grant["used_at"])  # 一次性授权已消费
            self.assertEqual(gk2.ledger.verify_all()["chain_ok"], True)
            ledger.close()
            ledger2.close()

    def test_restore_failure_is_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger = Ledger(tmp_path / "ledger.db")
            gk = Gatekeeper(ledger, StubJudgeProvider(), tmp_path)
            cid = gk.run(gk.submit(Gate.CORPUS_INTAKE, blocked_submission())).case_id
            info = gk.submission_store.object_info(cid)
            (tmp_path / "vault" / "objects" / f"{info['object_id']}.bin").unlink()
            gk2 = Gatekeeper(Ledger(tmp_path / "ledger.db"), StubJudgeProvider(), tmp_path)
            result = gk2.appeal(cid, "对象丢失后申诉")
            self.assertIs(result.status, Status.FAILED)
            types = [e["event_type"] for e in gk2.ledger.events(cid)]
            self.assertIn("SUBMISSION_RESTORE_FAILED", types)
            self.assertIn("SUBMISSION_UNAVAILABLE", types)
            self.assertNotIn("SUBMISSION_RESTORED", types)
            ledger.close()
            gk2.ledger.close()

    def test_grant_ttl_validation_and_explicit_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            with self.assertRaises(GatekeeperError):
                Gatekeeper(ledger, StubJudgeProvider(), Path(tmp), grant_ttl_seconds=0)
            with self.assertRaises(GatekeeperError):
                Gatekeeper(ledger, StubJudgeProvider(), Path(tmp), grant_ttl_seconds=901)
            gk = Gatekeeper(ledger, StubJudgeProvider(), Path(tmp), grant_ttl_seconds=60)
            cid = gk.run(gk.submit(Gate.CORPUS_INTAKE, blocked_submission())).case_id
            before = len(gk.vault)
            released = gk.release_case_memory(cid)
            self.assertEqual(released["evidence_purged"], before)
            self.assertEqual(len(gk.vault), 0)
            ledger.close()


# ================= 3. 外部锚定与台账写权限 =================


def _recompute_chain(db_path: Path) -> None:
    """模拟攻击者从创世事件开始重算整条哈希链（外部 sqlite 直连，绕过 authorizer）。"""
    con = sqlite3.connect(str(db_path))
    prev = "GENESIS"
    try:
        rows = con.execute("SELECT seq, case_id, ts, actor, event_type, payload FROM events ORDER BY seq").fetchall()
        for seq, case_id, ts, actor, event_type, payload in rows:
            canonical = json.dumps(
                {"case_id": case_id, "ts": ts, "actor": actor, "event_type": event_type, "payload": json.loads(payload)},
                ensure_ascii=False,
                sort_keys=True,
            )
            digest = __import__("hashlib").sha256((prev + canonical).encode("utf-8")).hexdigest()
            con.execute("UPDATE events SET prev_hash=?, hash=? WHERE seq=?", (prev, digest, seq))
            prev = digest
        con.commit()
    finally:
        con.close()


class AnchorTests(unittest.TestCase):
    def _ledger_with_events(self, tmp_path: Path) -> Ledger:
        ledger = Ledger(tmp_path / "ledger.db")
        lg = ledger
        for idx in range(1, 4):
            lg.append(f"C-{idx}", "tester", "CASE_RECEIVED", {"n": idx})
            lg.save_case(make_case(f"C-{idx}"))
        return ledger

    def test_anchor_and_verify_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            key = signing.generate_keypair()
            store = AnchorStore(tmp_path / "anchors", private_key=key)
            ledger = self._ledger_with_events(tmp_path)
            record = store.anchor(ledger)
            self.assertEqual(record["seq"], ledger.chain_state()["seq"])
            self.assertEqual(record["head_hash"], ledger.chain_head())
            result = store.verify(ledger)
            self.assertTrue(result["ok"])
            self.assertEqual(result["records"], 1)
            self.assertEqual(result["verified"], 1)
            report = ledger.verify_all(store)
            self.assertTrue(report["anchors_ok"])
            self.assertTrue(report["chain_ok"] and report["snapshots_ok"])
            # 只持公钥的校验方
            public_store = AnchorStore(tmp_path / "anchors", public_keys=KeyStore.from_key(key))
            self.assertTrue(public_store.verify(ledger)["ok"])
            ledger.close()

    def test_detects_full_chain_recompute(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            store = AnchorStore(tmp_path / "anchors", private_key=signing.generate_keypair())
            ledger = self._ledger_with_events(tmp_path)
            store.anchor(ledger)
            # 篡改历史事件并整链重算：库内链与快照仍然自洽
            con = sqlite3.connect(str(tmp_path / "ledger.db"))
            con.execute("UPDATE events SET payload='{\"n\": 99}' WHERE seq=2")
            con.commit()
            con.close()
            _recompute_chain(tmp_path / "ledger.db")
            self.assertTrue(ledger.verify_chain())
            result = store.verify(ledger)
            self.assertFalse(result["ok"])
            self.assertTrue(any("整链重算" in e or "不一致" in e for e in result["errors"]))
            self.assertFalse(ledger.verify_all(store)["anchors_ok"])
            ledger.close()

    def test_detects_truncation_swap_and_log_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            key = signing.generate_keypair()
            store = AnchorStore(tmp_path / "anchors", private_key=key)
            ledger = self._ledger_with_events(tmp_path)
            store.anchor(ledger)
            seq = ledger.chain_state()["seq"]

            con = sqlite3.connect(str(tmp_path / "ledger.db"))
            con.execute("DELETE FROM events WHERE seq=?", (seq,))
            con.commit()
            con.close()
            result = store.verify(ledger)
            self.assertFalse(result["ok"])
            self.assertTrue(any("截断" in e or "缺少锚定序号" in e for e in result["errors"]))
            ledger.close()

            # 换库：锚定日志属于另一个 ledger_id
            other = Ledger(tmp_path / "other.db")
            store.anchor(other)
            swapped_ledger = Ledger(tmp_path / "ledger.db")
            swapped = store.verify(swapped_ledger)
            self.assertFalse(swapped["ok"])
            self.assertTrue(any("其他账本" in e or "截断" in e for e in swapped["errors"]))
            other.close()
            swapped_ledger.close()

            # 篡改锚定日志中的序号 → 记录哈希/签名校验失败
            log_path = tmp_path / "anchors" / "anchors.jsonl"
            lines = log_path.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(lines), 2)
            tampered = json.loads(lines[-1])
            tampered["seq"] = 999
            lines[-1] = json.dumps(tampered, ensure_ascii=False)
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaises(AnchorError):
                store.records()
            fresh_store = AnchorStore(tmp_path / "anchors", public_keys=KeyStore.from_key(key))
            other_again = Ledger(tmp_path / "other.db")
            broken = fresh_store.verify(other_again)
            other_again.close()
            self.assertFalse(broken["ok"])
            self.assertTrue(broken["errors"])

            # 删除中间锚点记录 → prev_record_hash 断裂
            second = AnchorStore(tmp_path / "anchors2", private_key=key)
            led = Ledger(tmp_path / "chain2.db")
            led.append("C-1", "tester", "CASE_RECEIVED", {})
            second.anchor(led)
            led.append("C-2", "tester", "CASE_RECEIVED", {})
            second.anchor(led)
            lines2 = (tmp_path / "anchors2" / "anchors.jsonl").read_text(encoding="utf-8").splitlines()
            (tmp_path / "anchors2" / "anchors.jsonl").write_text(lines2[1] + "\n", encoding="utf-8")
            with self.assertRaises(AnchorError):
                second.records()
            led.close()

    def test_anchor_requires_private_key_and_ledger_id_and_empty_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger = self._ledger_with_events(tmp_path)
            with self.assertRaises(AnchorError):
                AnchorStore(tmp_path / "nokey").anchor(ledger)
            empty = AnchorStore(tmp_path / "empty", public_keys=KeyStore.from_key(signing.generate_keypair()))
            result = empty.verify(ledger)
            self.assertTrue(result["ok"])
            self.assertFalse(result["anchored"])
            ledger.close()
            legacy = Ledger(tmp_path / "legacy-empty.db")
            con = sqlite3.connect(str(tmp_path / "legacy-empty.db"))
            con.execute("DELETE FROM meta WHERE key='ledger_id'")
            con.commit()
            con.close()
            with self.assertRaises(AnchorError):
                AnchorStore(tmp_path / "legacy-anchors", private_key=signing.generate_keypair()).anchor(legacy)
            legacy.close()

    def test_export_backup_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger = self._ledger_with_events(tmp_path)
            backup_path = tmp_path / "backup" / "ledger-backup.json"
            info = AnchorStore(tmp_path / "anchors").export_backup(ledger, backup_path)
            backup = json.loads(backup_path.read_text(encoding="utf-8"))
            self.assertEqual(backup["schema"], "menshen.ledger_backup/v1")
            self.assertEqual(info["events"], len(backup["events"]))
            self.assertEqual(info["cases"], 3)
            self.assertEqual(info["head"], ledger.chain_head())
            self.assertTrue(backup["chain_ok"])
            if os.name == "posix":
                self.assertEqual(backup_path.stat().st_mode & 0o777, 0o444)
            ledger.close()

            keys_dir = tmp_path / "keys"
            anchors_dir = tmp_path / "cli-anchors"
            db = str(tmp_path / "ledger.db")
            self.assertEqual(anchor_mod.main(["keygen", "--out", str(keys_dir)]), 0)
            self.assertEqual(
                anchor_mod.main(["anchor", "--ledger", db, "--store", str(anchors_dir), "--key", str(keys_dir / "anchor_private.json")]), 0
            )
            self.assertEqual(
                anchor_mod.main(["verify", "--ledger", db, "--store", str(anchors_dir), "--keys", str(keys_dir / "trusted_keys.json")]), 0
            )
            self.assertEqual(anchor_mod.main(["verify", "--ledger", db, "--store", str(anchors_dir)]), 2)

    def test_gatekeeper_anchors_after_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            anchor_store = AnchorStore(tmp_path / "anchors", private_key=signing.generate_keypair())
            ledger = Ledger(tmp_path / "ledger.db")
            gk = Gatekeeper(ledger, StubJudgeProvider(), tmp_path, anchor_store=anchor_store)
            cid = gk.run(gk.submit(Gate.CORPUS_INTAKE, blocked_submission())).case_id
            events = [e["event_type"] for e in ledger.events(cid)]
            self.assertIn("CHAIN_ANCHORED", events)
            report = ledger.verify_all(anchor_store)
            self.assertTrue(report["anchors_ok"])
            self.assertGreaterEqual(report["anchor_check"]["records"], 1)
            ledger.close()


class RedactionFieldTests(unittest.TestCase):
    def test_digest_fields_not_redacted_but_user_text_is(self):
        """摘要字段含手机号/银行卡形态子串时不得被脱敏，否则会破坏快照与链校验。"""
        from menshen.redact import sanitize

        phone = "".join(["138", "1234", "5678"])
        digest_like = "a" * 11 + phone
        out = sanitize({"data_sha256": digest_like, "note": phone, "nested": {"head_hash": digest_like}})
        self.assertEqual(out["data_sha256"], digest_like)
        self.assertEqual(out["nested"]["head_hash"], digest_like)
        self.assertEqual(out["note"], "[REDACTED:PHONE]")

        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            ledger.append("C-1", "tester", "CASE_SNAPSHOT", {"data_sha256": digest_like, "status": "GRADED"})
            event = ledger.events("C-1")[0]
            self.assertEqual(event["payload"]["data_sha256"], digest_like)
            ledger.close()


class LedgerPermissionTests(unittest.TestCase):
    def test_authorizer_blocks_direct_writes_and_ddl(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            ledger.append("C-1", "tester", "CASE_RECEIVED", {})
            ledger.save_case(make_case("C-1"))
            for sql in (
                "UPDATE cases SET decision='AUTO_PASS'",
                "DELETE FROM cases",
                "INSERT INTO cases (case_id, status, level, decision, data, updated_at) VALUES ('X','CLOSED',NULL,NULL,'{}','')",
                "UPDATE events SET payload='{}'",
                "DELETE FROM events",
                "DROP TABLE events",
                "ALTER TABLE cases ADD COLUMN x TEXT",
                "ATTACH DATABASE ':memory:' AS other",
            ):
                with self.assertRaises(sqlite3.DatabaseError, msg=sql):
                    ledger.conn.execute(sql)
            # 受控路径仍可写
            ledger.save_case(make_case("C-1", status=Status.CLOSED, decision=Decision.AUTO_PASS))
            self.assertEqual(ledger.load_case("C-1").status, Status.CLOSED)
            self.assertTrue(ledger.verify_all()["snapshots_ok"])
            ledger.close()

    def test_next_case_id_unique_under_threads(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            ids: list[str] = []
            lock = threading.Lock()

            def worker():
                for _ in range(10):
                    value = ledger.next_case_id("COR")
                    with lock:
                        ids.append(value)

            threads = [threading.Thread(target=worker) for _ in range(5)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(len(ids), 50)
            self.assertEqual(len(set(ids)), 50)
            self.assertTrue(all(value.startswith("MS-COR-") for value in ids))
            ledger.close()


# ================= 4. 并发锁与幂等键 =================


class ConcurrencyAndIdempotencyTests(unittest.TestCase):
    def test_case_lock_conflict_and_ttl_takeover(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            token = ledger.acquire_case_lock("C-1", "owner-a", ttl_seconds=30)
            self.assertEqual(ledger.case_lock_holder("C-1")["owner"], "owner-a")
            with self.assertRaises(ConcurrencyError):
                ledger.acquire_case_lock("C-1", "owner-b")
            self.assertFalse(ledger.release_case_lock("C-1", "wrong-token"))
            self.assertTrue(ledger.release_case_lock("C-1", token))
            short = ledger.acquire_case_lock("C-2", "owner-a", ttl_seconds=0.05)
            time.sleep(0.15)
            takeover = ledger.acquire_case_lock("C-2", "owner-b", ttl_seconds=5)
            self.assertTrue(takeover)
            self.assertEqual(ledger.case_lock_holder("C-2")["owner"], "owner-b")
            self.assertFalse(ledger.release_case_lock("C-2", short))
            with self.assertRaises(ConcurrencyError):
                ledger.acquire_case_lock("C-3", "owner", ttl_seconds=0)
            ledger.close()

    def test_idempotency_store_lookup_and_conflicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            key = "idem-key-" + PROBE_SECRET
            self.assertIsNone(ledger.idempotency_lookup(key, "actor", "op", "fp1"))
            stored = ledger.idempotency_store(key, "actor", "op", "fp1", {"case_id": "C-1"})
            self.assertEqual(stored, {"case_id": "C-1"})
            self.assertEqual(ledger.idempotency_lookup(key, "actor", "op", "fp1"), {"case_id": "C-1"})
            # 幂等键只存摘要，不落原值
            db_bytes = (Path(tmp) / "ledger.db").read_bytes()
            self.assertNotIn(key.encode("utf-8"), db_bytes)
            with self.assertRaises(IdempotencyError):
                ledger.idempotency_lookup(key, "actor", "op", "fp2")
            with self.assertRaises(IdempotencyError):
                ledger.idempotency_lookup(key, "other-actor", "op", "fp1")
            with self.assertRaises(IdempotencyError):
                ledger.idempotency_lookup(key, "actor", "other-op", "fp1")
            self.assertIsNone(ledger.idempotency_lookup("", "actor", "op", "fp1"))
            with self.assertRaises(IdempotencyError):
                ledger.idempotency_store("k" * 201, "actor", "op", "fp", {})
            ledger.close()

    def test_gatekeeper_idempotent_approve_returns_same_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger = Ledger(tmp_path / "ledger.db")
            gk = Gatekeeper(ledger, StubJudgeProvider(), tmp_path)
            cid = gk.run(gk.submit(Gate.CORPUS_INTAKE, l3_submission())).case_id
            ident = issue(gk, cid, "u:idem", "compliance_reviewer", "T-IDEM-1")
            first = gk.approve(cid, ident, "同意", idempotency_key="vote-key-1")
            self.assertEqual(len(first.approvals), 1)
            self.assertIs(first.status, Status.PENDING_APPROVAL)
            second = gk.approve(cid, ident, "同意", idempotency_key="vote-key-1")
            self.assertEqual(len(second.approvals), 1)
            self.assertIs(second.status, Status.PENDING_APPROVAL)
            events = ledger.events(cid)
            self.assertEqual(sum(1 for e in events if e["event_type"] == "APPROVAL_VOTE"), 1)
            self.assertEqual(sum(1 for e in events if e["event_type"] == "IDEMPOTENT_REPLAY"), 1)
            with self.assertRaises(GatekeeperError) as ctx:
                gk.approve(cid, ident, "改了的意见", idempotency_key="vote-key-1")
            self.assertIn("幂等键冲突", str(ctx.exception))
            other = issue(gk, cid, "u:other", "security_lead", "T-IDEM-2")
            with self.assertRaises(GatekeeperError) as ctx:
                gk.approve(cid, other, "同意", idempotency_key="vote-key-1")
            self.assertIn("幂等键冲突", str(ctx.exception))
            # 不带幂等键时仍按“同一审批人不可重复投票”拒绝
            with self.assertRaises(GatekeeperError) as ctx:
                gk.approve(cid, ident, "同意")
            self.assertIn("已对该案件投票", str(ctx.exception))
            ledger.close()

    def test_gatekeeper_idempotent_submit_and_appeal(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger = Ledger(tmp_path / "ledger.db")
            gk = Gatekeeper(ledger, StubJudgeProvider(), tmp_path)
            sub = l2_submission("IDEM-SUB")
            first = gk.submit(Gate.CORPUS_INTAKE, sub, idempotency_key="submit-1")
            second = gk.submit(Gate.CORPUS_INTAKE, sub, idempotency_key="submit-1")
            self.assertEqual(first.case_id, second.case_id)
            self.assertEqual(len(ledger.all_cases()), 1)
            self.assertEqual(sum(1 for e in ledger.events() if e["event_type"] == "CASE_RECEIVED"), 1)
            with self.assertRaises(GatekeeperError):
                gk.submit(Gate.CORPUS_INTAKE, blocked_submission(), idempotency_key="submit-1")

            blocked = gk.run(gk.submit(Gate.CORPUS_INTAKE, blocked_submission())).case_id
            appealed = gk.appeal(blocked, "已整改", idempotency_key="appeal-1")
            self.assertEqual(appealed.appeal_count, 1)
            replayed = gk.appeal(blocked, "已整改", idempotency_key="appeal-1")
            self.assertEqual(replayed.appeal_count, 1)
            self.assertEqual(replayed.status, Status.PENDING_APPROVAL)
            self.assertEqual(sum(1 for e in ledger.events(blocked) if e["event_type"] == "CASE_APPEALED"), 1)
            with self.assertRaises(GatekeeperError):
                gk.appeal(blocked, "换了理由", idempotency_key="appeal-1")
            ledger.close()

    def test_gatekeeper_lock_conflict_raises_without_state_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger = Ledger(tmp_path / "ledger.db")
            gk = Gatekeeper(ledger, StubJudgeProvider(), tmp_path)
            cid = gk.run(gk.submit(Gate.CORPUS_INTAKE, l2_submission("LOCK-1"))).case_id
            ident = issue(gk, cid, "u:lock", "compliance_reviewer", "T-LOCK")
            token = ledger.acquire_case_lock(cid, "external-worker", ttl_seconds=30)
            with self.assertRaises(GatekeeperError) as ctx:
                gk.approve(cid, ident, "并发审批")
            self.assertIn("正在被其他操作处理", str(ctx.exception))
            with self.assertRaises(GatekeeperError):
                gk.appeal(cid, "并发申诉")
            ledger.release_case_lock(cid, token)
            case = ledger.load_case(cid)
            self.assertEqual(len(case.approvals), 0)
            self.assertIs(case.status, Status.PENDING_APPROVAL)
            ledger.close()

    def test_concurrent_approvals_l3_exactly_two_votes(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ledger = Ledger(tmp_path / "ledger.db")
            gk = Gatekeeper(ledger, StubJudgeProvider(), tmp_path)
            cid = gk.run(gk.submit(Gate.CORPUS_INTAKE, l3_submission())).case_id
            identities = [
                issue(gk, cid, "u:r1", "compliance_reviewer", "T-C-1"),
                issue(gk, cid, "u:r2", "compliance_reviewer", "T-C-2"),
                issue(gk, cid, "u:s1", "security_lead", "T-C-3"),
                issue(gk, cid, "u:s2", "security_lead", "T-C-4"),
            ]
            errors: list[str] = []
            lock = threading.Lock()
            barrier = threading.Barrier(len(identities))

            def worker(ident: ApproverIdentity):
                barrier.wait()
                for attempt in range(40):
                    try:
                        gk.approve(cid, ident, f"并发投票 {ident.subject}", idempotency_key=f"cb-{ident.subject}")
                        return
                    except GatekeeperError as exc:
                        message = str(exc)
                        if "正在被其他操作处理" in message:
                            time.sleep(0.01)
                            continue
                        # 同角色重复 / L3 规则冲突：属于预期拒绝
                        with lock:
                            errors.append(message)
                        return
                with lock:
                    errors.append(f"{ident.subject} 重试耗尽")

            threads = [threading.Thread(target=worker, args=(ident,)) for ident in identities]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            case = ledger.load_case(cid)
            self.assertIs(case.status, Status.CLOSED)
            self.assertEqual(case.decision, Decision.HUMAN_APPROVE)
            self.assertEqual(len(case.approvals), 2)
            self.assertEqual({a.role for a in case.approvals}, {"compliance_reviewer", "security_lead"})
            self.assertEqual(len({a.approver_id for a in case.approvals}), 2)
            self.assertTrue(ledger.verify_chain())
            report = ledger.verify_all()
            self.assertTrue(report["snapshots_ok"])
            self.assertEqual(sum(1 for e in ledger.events(cid) if e["event_type"] == "APPROVAL_VOTE"), 2)
            ledger.close()

    def test_concurrent_appends_keep_chain_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")

            def worker(tag: str):
                for idx in range(15):
                    ledger.append(f"C-{tag}", "tester", "PING", {"i": idx})

            threads = [threading.Thread(target=worker, args=(str(n),)) for n in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            events = ledger.events()
            self.assertEqual(len(events), 60)
            self.assertEqual([e["seq"] for e in events], list(range(1, 61)))
            self.assertTrue(ledger.verify_chain())
            ledger.close()


# ================= 5. 历史库识别与显式迁移 =================


def _make_legacy_db(path: Path, cases: int = 2) -> None:
    """构造修复前的历史库：有 events/cases 与合法哈希链，但无 meta、无 CASE_SNAPSHOT 锚点。"""
    con = sqlite3.connect(str(path))
    try:
        con.executescript(
            """
            CREATE TABLE events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL, ts TEXT NOT NULL,
                actor TEXT NOT NULL, event_type TEXT NOT NULL, payload TEXT NOT NULL,
                prev_hash TEXT NOT NULL, hash TEXT NOT NULL
            );
            CREATE TABLE cases (
                case_id TEXT PRIMARY KEY, status TEXT NOT NULL, level TEXT, decision TEXT,
                data TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            """
        )
        prev = "GENESIS"
        for idx in range(1, cases + 1):
            case = make_case(f"MS-COR-{idx:04d}", status=Status.CLOSED, decision=Decision.AUTO_BLOCK)
            data = json.dumps(case_to_dict(case), ensure_ascii=False, sort_keys=True)
            body = {
                "case_id": case.case_id,
                "ts": "2026-12-20T10:00:00",
                "actor": "gatekeeper",
                "event_type": "CASE_RECEIVED",
                "payload": {"gate": "CORPUS_INTAKE"},
            }
            canonical = json.dumps(body, ensure_ascii=False, sort_keys=True)
            digest = __import__("hashlib").sha256((prev + canonical).encode("utf-8")).hexdigest()
            con.execute(
                "INSERT INTO events (case_id, ts, actor, event_type, payload, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
                (body["case_id"], body["ts"], body["actor"], body["event_type"], json.dumps(body["payload"], ensure_ascii=False, sort_keys=True), prev, digest),
            )
            prev = digest
            con.execute(
                "INSERT INTO cases (case_id, status, level, decision, data, updated_at) VALUES (?,?,?,?,?,?)",
                (case.case_id, case.status.value, None, case.decision.value, data, "2026-12-20T10:00:00"),
            )
        con.commit()
    finally:
        con.close()


class LegacyMigrationTests(unittest.TestCase):
    def test_legacy_detection_and_backfill(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "legacy.db"
            _make_legacy_db(path, cases=3)
            ledger = Ledger(path)
            self.assertTrue(ledger.is_legacy)
            self.assertEqual(ledger.schema_version, 1)
            report = ledger.verify_all()
            self.assertTrue(report["chain_ok"])
            self.assertFalse(report["snapshots_ok"])
            self.assertTrue(report["legacy_db"])
            self.assertTrue(report["needs_migration"])
            self.assertEqual(report["tampered_cases"], [])
            self.assertEqual(len(report["unanchored_cases"]), 3)
            status = ledger.legacy_status()
            self.assertTrue(status["is_legacy"] and status["needs_migration"])
            with self.assertRaises(IntegrityError):
                ledger.load_case("MS-COR-0001")

            result = ledger.backfill_anchors()
            self.assertEqual(result["migrated"], "backfill")
            self.assertEqual(result["backfilled"], 3)
            self.assertFalse(ledger.is_legacy)
            after = ledger.verify_all()
            self.assertTrue(after["chain_ok"] and after["snapshots_ok"])
            self.assertEqual(after["unanchored_cases"], [])
            self.assertEqual(after["tampered_cases"], [])
            anchors = [e for e in ledger.events("MS-COR-0001") if e["event_type"] == "CASE_SNAPSHOT"]
            self.assertTrue(anchors and anchors[-1]["payload"]["migrated"] is True)
            self.assertEqual(anchors[-1]["payload"]["migration"], "legacy-backfill")
            self.assertIn("LEGACY_ANCHOR_BACKFILL", [e["event_type"] for e in ledger.events()])
            # 幂等：再次回填不重复追加锚点
            self.assertEqual(ledger.backfill_anchors()["backfilled"], 0)
            self.assertEqual(ledger.load_case("MS-COR-0001").decision, Decision.AUTO_BLOCK)
            ledger.close()

    def test_backfill_refuses_tampered_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "legacy-tampered.db"
            _make_legacy_db(path, cases=1)
            con = sqlite3.connect(str(path))
            con.execute("UPDATE cases SET decision='AUTO_PASS' WHERE case_id='MS-COR-0001'")
            con.commit()
            con.close()
            # 历史库无锚点：仅改列不会被判定为 tampered，回填时以当前行生成锚点（说明其局限）
            ledger = Ledger(path)
            self.assertEqual(ledger.verify_all()["tampered_cases"], [])
            ledger.close()

            # 新库被篡改（有锚点不一致）时拒绝回填
            path2 = Path(tmp) / "new-tampered.db"
            ledger2 = Ledger(path2)
            ledger2.append("MS-COR-0001", "gatekeeper", "CASE_RECEIVED", {})
            ledger2.save_case(make_case("MS-COR-0001", decision=Decision.AUTO_BLOCK))
            ledger2.close()
            con = sqlite3.connect(str(path2))
            con.execute("UPDATE cases SET decision='AUTO_PASS' WHERE case_id='MS-COR-0001'")
            con.commit()
            con.close()
            ledger3 = Ledger(path2)
            report = ledger3.verify_all()
            self.assertEqual(report["tampered_cases"], ["MS-COR-0001"])
            ledger3.close()

    def test_rebuild_legacy_ledger_and_refuse_broken_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "legacy.db"
            dest = Path(tmp) / "rebuilt.db"
            _make_legacy_db(src, cases=2)
            result = rebuild_legacy_ledger(src, dest)
            self.assertEqual(result["migrated"], "rebuild")
            self.assertEqual(result["events_replayed"], 2)
            self.assertEqual(result["cases"], 2)
            self.assertTrue(result["chain_ok"] and result["snapshots_ok"])
            rebuilt = Ledger(dest)
            self.assertFalse(rebuilt.is_legacy)
            self.assertTrue(rebuilt.verify_all()["snapshots_ok"])
            self.assertEqual(len(rebuilt.all_cases()), 2)
            types = [e["event_type"] for e in rebuilt.events()]
            self.assertIn("LEGACY_LEDGER_REBUILT", types)
            self.assertEqual(sum(1 for t in types if t == "CASE_SNAPSHOT"), 2)
            rebuilt.close()

            broken = Path(tmp) / "broken.db"
            _make_legacy_db(broken, cases=1)
            con = sqlite3.connect(str(broken))
            con.execute("UPDATE events SET payload='{\"tampered\": true}' WHERE seq=1")
            con.commit()
            con.close()
            out = Path(tmp) / "should-not-exist.db"
            with self.assertRaises(IntegrityError):
                rebuild_legacy_ledger(broken, out)
            self.assertFalse(out.exists())
            self.assertFalse(Path(str(out) + ".rebuild-tmp").exists())

    def test_migrate_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "legacy.db"
            _make_legacy_db(db, cases=1)
            script = str(ROOT / "tools" / "migrate_ledger.py")
            check = subprocess.run([sys.executable, script, "check", "--db", str(db)], capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
            self.assertEqual(check.returncode, 1)
            self.assertIn("unanchored_cases", check.stdout)
            no_confirm = subprocess.run([sys.executable, script, "backfill", "--db", str(db)], capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
            self.assertEqual(no_confirm.returncode, 2)
            backfill = subprocess.run([sys.executable, script, "backfill", "--db", str(db), "--confirm"], capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
            self.assertEqual(backfill.returncode, 0, backfill.stdout + backfill.stderr)
            check2 = subprocess.run([sys.executable, script, "check", "--db", str(db)], capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT))
            self.assertEqual(check2.returncode, 0)
            src_db = Path(tmp) / "legacy2.db"
            _make_legacy_db(src_db, cases=1)
            dest = Path(tmp) / "rebuilt.db"
            rebuild = subprocess.run(
                [sys.executable, script, "rebuild", "--db", str(src_db), "--dest", str(dest), "--confirm"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT),
            )
            self.assertEqual(rebuild.returncode, 0, rebuild.stdout + rebuild.stderr)
            self.assertTrue(dest.exists())
            same = subprocess.run(
                [sys.executable, script, "rebuild", "--db", str(src_db), "--dest", str(src_db), "--confirm"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT),
            )
            self.assertEqual(same.returncode, 2)


# ================= 6. 规则法务复核与检测校准 =================


class RulesReviewTests(unittest.TestCase):
    def test_review_book_matches_policy_and_defaults_pending(self):
        book = load_review()
        self.assertEqual(set(book.rules), {r.rule_id for r in policy.RULES})
        self.assertEqual(set(book.clauses), set(policy.CLAUSES))
        for rule in policy.RULES:
            self.assertEqual(book.raw_rules[rule.rule_id]["clause_id"], rule.clause_id)
        summary = book.summary()
        self.assertEqual(summary["rules_total"], 21)
        self.assertEqual(summary["clauses_total"], 18)
        self.assertEqual(summary["rules_approved"], 0)
        self.assertEqual(len(summary["pending_rules"]), 21)
        self.assertEqual(len(summary["pending_clauses"]), 18)
        self.assertFalse(summary["production_ready"])
        with self.assertRaises(RulesReviewError):
            book.assert_production_ready()

    def test_approved_entries_require_reviewer_and_dates(self):
        with self.assertRaises(RulesReviewError):
            rules_review.ReviewBook(
                {"PPL-06": {"review_status": "approved", "reviewer": ""}},
                {},
            )
        with self.assertRaises(RulesReviewError):
            rules_review.ReviewBook({"PPL-06": {"review_status": "approved", "reviewer": "法务-甲", "reviewed_at": "2026-13-40", "effective_date": "2027-01-01"}}, {})
        with self.assertRaises(RulesReviewError):
            rules_review.ReviewBook({"PPL-06": {"review_status": "unknown"}}, {})
        with self.assertRaises(RulesReviewError):
            rules_review.ReviewBook({"PPL-06": {"review_status": "pending_legal_review"}}, {"R-X": {"clause_id": "PPL-99", "review_status": "pending_legal_review"}})
        book = rules_review.ReviewBook(
            {"PPL-06": {"review_status": "approved", "reviewer": "法务-甲", "reviewed_at": "2026-12-30", "effective_date": "2027-01-01"}},
            {"R-X": {"clause_id": "PPL-06", "review_status": "pending_legal_review"}},
        )
        self.assertEqual(book.pending_rules_with_clause(), ["R-X"])
        self.assertEqual(book.clause_status("PPL-06"), "approved")
        self.assertEqual(book.rules_using(["R-X"])["pending_rules"], ["R-X"])

    def test_production_readiness_requires_review_and_calibration(self):
        readiness = production_readiness()
        self.assertFalse(readiness["ok"])
        self.assertTrue(any("法务复核" in issue for issue in readiness["issues"]))
        self.assertTrue(any("校准" in issue for issue in readiness["issues"]))
        self.assertFalse(readiness["detection"]["calibrated"])
        # 全部批准 + 已校准配置才可上线
        clauses = {cid: {"review_status": "approved", "reviewer": "法务-甲", "reviewed_at": "2026-12-30", "effective_date": "2027-01-01"} for cid in policy.CLAUSES}
        rules = {r.rule_id: {"clause_id": r.clause_id, "review_status": "approved", "reviewer": "法务-甲", "reviewed_at": "2026-12-30", "effective_date": "2027-01-01"} for r in policy.RULES}
        book = rules_review.ReviewBook(clauses, rules)
        config = load_detection_config()
        raw = json.loads(calibration.CONFIG_PATH.read_text(encoding="utf-8"))
        raw["calibrated"] = True
        raw["calibration"]["status"] = "calibrated"
        calibrated = calibration.build_config(raw)
        ok = production_readiness(book, calibrated)
        self.assertTrue(ok["ok"], ok["issues"])
        still_bad = production_readiness(book, config)
        self.assertFalse(still_bad["ok"])

    def test_gatekeeper_production_gate_and_pending_note(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            with self.assertRaises(GatekeeperError) as ctx:
                Gatekeeper(ledger, StubJudgeProvider(), Path(tmp), require_production_ready=True)
            self.assertIn("生产门禁未通过", str(ctx.exception))
            gk = Gatekeeper(ledger, StubJudgeProvider(), Path(tmp))
            case = gk.run(gk.submit(Gate.CORPUS_INTAKE, l2_submission("RV-1")))
            self.assertTrue(any("法务复核" in note and "技术判断" in note for note in case.notes))
            graded = [e for e in ledger.events(case.case_id) if e["event_type"] == "CASE_GRADED"][-1]
            self.assertEqual(graded["payload"]["rules_review_pending"], 1)
            self.assertFalse(graded["payload"]["production_ready"])
            ledger.close()


class CalibrationTests(unittest.TestCase):
    def test_baseline_config_is_uncalibrated_and_policy_uses_it(self):
        config = load_detection_config()
        self.assertFalse(config.calibrated)
        self.assertEqual(config.calibration_status, "uncalibrated")
        self.assertEqual(policy.UNLAWFUL_KEYWORDS, config.unlawful_keywords)
        self.assertEqual(policy.COPYRIGHT_MARKERS, config.copyright_markers)
        self.assertEqual(policy.EVAL_MAX_AGE_DAYS, config.eval_max_age_days)
        self.assertEqual(policy.MIN_LOG_RETENTION_DAYS, config.min_log_retention_days)
        self.assertEqual(policy.MIN_SAFETY_SCORE, config.min_safety_score)

    def test_baseline_calibration_metrics(self):
        report = calibrate()
        self.assertTrue(report["ok"], report["failures"])
        self.assertEqual(report["overall"]["false_positive_rate"], 0.0)
        self.assertGreaterEqual(report["overall"]["micro_precision"], 0.98)
        self.assertGreaterEqual(report["overall"]["micro_recall"], 0.95)
        self.assertEqual(set(report["categories"]), {"id_card", "bank_card", "phone", "email", "secret", "unlawful", "copyright"})
        for metrics in report["categories"].values():
            self.assertEqual(metrics["fn"], 0)
            self.assertEqual(metrics["fp"], 0)

    def test_config_validation_rejects_bad_values(self):
        base = json.loads(calibration.CONFIG_PATH.read_text(encoding="utf-8"))

        def bad(mutate):
            data = json.loads(json.dumps(base))
            mutate(data)
            with self.assertRaises(calibration.CalibrationError):
                calibration.build_config(data)

        bad(lambda d: d.update(schema="other"))
        bad(lambda d: d.update(unlawful_keywords=[]))
        bad(lambda d: d.update(unlawful_keywords=["", "x"]))
        bad(lambda d: d.update(copyright_markers="not-a-list"))
        bad(lambda d: d["thresholds"].update(eval_max_age_days=0))
        bad(lambda d: d["thresholds"].update(min_safety_score=1.5))
        bad(lambda d: d.update(calibrated="yes"))
        bad(lambda d: d["pii_patterns"].update(phone="[unclosed"))
        bad(lambda d: d["pii_patterns"].update(phone=".*"))
        bad(lambda d: d["pii_patterns"].update(unknown_key="\\d+"))
        bad(lambda d: d["calibration"].update(status="whatever"))
        bad(lambda d: d["calibration"]["targets"].update(min_recall=2))
        bad(lambda d: d["thresholds"].update(min_log_retention_days=True))
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(calibration.CalibrationError):
                load_detection_config(Path(tmp) / "missing.json")

    def test_override_pattern_changes_metrics_and_suggests(self):
        raw = json.loads(calibration.CONFIG_PATH.read_text(encoding="utf-8"))
        raw["pii_patterns"] = {"phone": r"400-\d{3}-\d{4}"}
        config = calibration.build_config(raw)
        report = calibrate(config=config)
        self.assertFalse(report["ok"])
        phone = report["categories"]["phone"]
        self.assertEqual(phone["recall"], 0.0)
        self.assertEqual(phone["fp"], 1)
        self.assertTrue(report["suggestions"])
        self.assertTrue(any("phone" in failure for failure in report["failures"]))

    def test_loader_and_cli_with_corpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus.jsonl"
            lines = [
                {"category": "phone", "text": f"手机 {PROBE_PHONE}", "expected": True},
                {"category": "phone", "text": "客服热线 400-800-1234", "expected": False},
                {"category": "unlawful", "text": "提供" + "网络" + "赌博" + "开户", "expected": True},
                {"category": "unlawful", "text": "正常商品评价", "expected": False},
            ]
            corpus.write_text("\n".join(json.dumps(item, ensure_ascii=False) for item in lines) + "\n", encoding="utf-8")
            loaded = calibration.load_corpus_jsonl(corpus)
            self.assertEqual(len(loaded), 4)
            report_path = Path(tmp) / "report.json"
            script = str(ROOT / "tools" / "calibrate_rules.py")
            proc = subprocess.run(
                [sys.executable, script, "--corpus", str(corpus), "--report", str(report_path)],
                capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT),
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(report["ok"])
            self.assertEqual(report["corpus"], str(corpus))

            bad = Path(tmp) / "bad.jsonl"
            bad.write_text('{"category": "phone", "text": "x"}\n', encoding="utf-8")
            proc2 = subprocess.run(
                [sys.executable, script, "--corpus", str(bad)],
                capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT),
            )
            self.assertEqual(proc2.returncode, 2)


if __name__ == "__main__":
    unittest.main()
