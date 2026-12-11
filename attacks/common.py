#!/usr/bin/env python3
"""attacks/common.py — tiện ích chung cho script mô phỏng tấn công (mục 7-8
của phuong_an_thu_log.md).

Mọi kịch bản TỰ gọi kubectl trực tiếp — KHÔNG dùng Stratus Red Team thật —
để tránh rò nhãn qua userAgent "stratus-red-team_<uuid>" và tên
namespace/object "stratus-red-team-*" cố định của nó (mục 7.2). Dùng cùng
phiên bản kubectl với personas/run_persona.py (v1.31.2, cùng image
persona-runner) nên userAgent của benign và attack giống nhau.

Mỗi lần "nổ" kịch bản ghi một run-manifest YAML vào
/srv/k8s-audit/runs/meta/<run_id>.yaml chứa toàn bộ audit_id đã phát sinh —
đây là CƠ SỞ DUY NHẤT để gán nhãn attack/attack_derived (mục 8.2-8.3); nhãn
không bao giờ được suy luận từ nội dung hành vi.
"""
import hashlib
import json
import os
import re
import subprocess
import uuid
from datetime import datetime, timezone, timedelta

import yaml

TZ_VN = timezone(timedelta(hours=7))
AUDIT_ID_RE = re.compile(r"Audit-Id:\s*([0-9a-fA-F-]+)", re.IGNORECASE)
META_DIR = "/srv/k8s-audit/runs/meta"
POLICY_PATH = "/srv/k8s-audit/policy/audit-policy.yaml"
AUDIT_LOG_PATH = os.environ.get("AUDIT_LOG_PATH", "/srv/k8s-audit/logs/audit.log")


def now_utc():
    return datetime.now(timezone.utc)


def is_off_hours(t_utc=None):
    """Giờ hành chính UTC+7: T2-T6, 08:30-12:00 và 13:30-18:00 (mục 6.1)."""
    local = (t_utc or now_utc()).astimezone(TZ_VN)
    if local.weekday() >= 5:
        return True
    hm = local.hour + local.minute / 60.0
    return not ((8.5 <= hm < 12.0) or (13.5 <= hm < 18.0))


def policy_sha256():
    try:
        with open(POLICY_PATH, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except FileNotFoundError:
        return "unknown"


def run_kubectl(kubeconfig, args, timeout=30, input_text=None):
    """Chạy kubectl -v=8, trả về (rc, stdout, stderr, audit_ids[]).

    KHÔNG raise khi rc != 0: một số bước tấn công CHỦ Ý thất bại (ví dụ
    carol-sre tự duyệt CSR của mình bị 403) — bản thân sự kiện Forbidden đó
    vẫn là tín hiệu audit cần ghi nhận, không phải lỗi script.
    """
    cmd = ["kubectl", f"--kubeconfig={kubeconfig}", "-v=8"] + args
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text)
        rc, out, err = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as e:
        rc, out, err = 124, "", str(e)
    audit_ids = sorted(set(AUDIT_ID_RE.findall(err)))
    return rc, out, err, audit_ids


def find_streaming_audit_ids(subresource, since_dt, until_dt, namespace=None, name=None, log_path=AUDIT_LOG_PATH):
    """Bù audit_id cho exec/attach/portforward THÀNH CÔNG: khi nâng cấp giao
    thức (101 Switching Protocols), apiserver hijack kết nối và tự viết
    response upgrade thô, không đi qua đường ghi header Audit-Id như response
    JSON thường — nên kubectl -v=8 không thấy header này để
    AUDIT_ID_RE bắt (đã xác nhận: lần exec bị 403 vẫn là response JSON thường
    nên vẫn có header, chỉ lần exec THÀNH CÔNG mới thiếu). Bù lại bằng cách
    khớp objectRef.subresource + mốc thời gian (và namespace/name nếu có) của
    chính lệnh gọi này trong audit.log — khớp theo metadata định danh request,
    không suy luận nhãn từ nội dung hành vi (vẫn đúng mục 8.1)."""
    found = []
    try:
        with open(log_path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if ev.get("stage") != "ResponseComplete":
                    continue
                obj = ev.get("objectRef") or {}
                if obj.get("subresource") != subresource:
                    continue
                if namespace is not None and obj.get("namespace") != namespace:
                    continue
                if name is not None and obj.get("name") != name:
                    continue
                ts_raw = ev.get("stageTimestamp")
                if not ts_raw:
                    continue
                ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                if since_dt <= ts <= until_dt:
                    found.append(ev["auditID"])
    except FileNotFoundError:
        pass
    return found


def rewrite_server(kubeconfig_path, new_server, out_path):
    """Sao kubeconfig sang out_path nhưng đổi server (dùng cho S5: cùng một
    chứng chỉ "bị đánh cắp" nhưng gửi request từ mạng lab-ext thay vì
    lab-users, để có sourceIP khác với lúc bob dùng bình thường)."""
    with open(kubeconfig_path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    for cluster in doc.get("clusters", []):
        cluster["cluster"]["server"] = new_server
    with open(out_path, "w", encoding="utf-8") as fh:
        yaml.safe_dump(doc, fh)
    os.chmod(out_path, 0o600)
    return out_path


class RunManifest:
    """Ghi lại một lần "nổ" kịch bản tấn công để gán nhãn sau này (mục 8.1)."""

    def __init__(self, scenario, mitre_ids, actor, source_ip, tool="kubectl-v1.31.2", speed="normal"):
        self.run_id = f"{scenario}-{uuid.uuid4().hex[:8]}"
        self.scenario = scenario
        self.mitre_ids = mitre_ids
        self.actor = actor
        self.source_ip = source_ip
        self.tool = tool
        self.speed = speed
        self.timing = "off-hours" if is_off_hours() else "business-hours"
        self.policy_sha256 = policy_sha256()
        self.audit_ids = []
        self.objects_created = []
        self.phases = {}

    def mark(self, phase):
        self.phases[phase] = now_utc().strftime("%Y-%m-%dT%H:%M:%SZ")

    def record(self, audit_ids, objects=None):
        for a in audit_ids:
            if a not in self.audit_ids:
                self.audit_ids.append(a)
        if objects:
            self.objects_created.extend(objects)

    def run(self, kubeconfig, args, objects=None, **kw):
        rc, out, err, audit_ids = run_kubectl(kubeconfig, args, **kw)
        self.record(audit_ids, objects)
        return rc, out, err

    def run_streaming(self, kubeconfig, args, subresource, namespace=None, name=None, objects=None, **kw):
        """Dùng thay run() cho exec/attach/portforward. KHÔNG dùng audit_id từ
        header-scrape của run_kubectl() ở đây: đã xác nhận bằng thực nghiệm
        rằng với exec, stderr -v=8 chứa Audit-Id của một vài request nội bộ
        KHÁC (không phải request exec thật — rc=0 nhưng vẫn ra audit_id sai),
        nên "if not audit_ids" không đáng tin — luôn dùng khớp theo
        objectRef.subresource + mốc thời gian (find_streaming_audit_ids),
        đúng cho cả trường hợp 403 (vẫn có subresource=exec) và 101."""
        since_dt = now_utc()
        rc, out, err, _ = run_kubectl(kubeconfig, args, **kw)
        until_dt = now_utc()
        audit_ids = find_streaming_audit_ids(subresource, since_dt, until_dt, namespace=namespace, name=name)
        self.record(audit_ids, objects)
        return rc, out, err

    def save(self):
        os.makedirs(META_DIR, exist_ok=True)
        path = os.path.join(META_DIR, f"{self.run_id}.yaml")
        doc = {
            "run_id": self.run_id,
            "scenario": self.scenario,
            "mitre_attack_ids": self.mitre_ids,
            "variant": {
                "actor": self.actor,
                "source_ip": self.source_ip,
                "tool": self.tool,
                "timing": self.timing,
                "speed": self.speed,
                "policy_sha256": self.policy_sha256,
            },
            "phases": self.phases,
            "audit_ids": self.audit_ids,
            "objects_created": self.objects_created,
        }
        with open(path, "w", encoding="utf-8") as fh:
            yaml.safe_dump(doc, fh, sort_keys=False, allow_unicode=True)
        print(f"[manifest] {path} ({len(self.audit_ids)} audit_id, {len(self.objects_created)} object)")
        return path
