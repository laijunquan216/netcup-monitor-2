"""Local provisioning protocol v1. Only ssh -> docker stdin, no HTTP write endpoint."""
import copy
import json
import os
import tempfile
from urllib.parse import urlsplit

import requests
from werkzeug.security import generate_password_hash


class Invalid(Exception):
    """Only stable codes may cross the SSH boundary."""


def atomic_save(path, data):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".nc-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(data, out, indent=2, ensure_ascii=False)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def qb_online(qb):
    if not all(qb.get(k) for k in ("host", "port", "user", "password")):
        return False
    try:
        base = f"http://{qb['host']}:{int(qb['port'])}/api/v2"
        with requests.Session() as s:
            r = s.post(base + "/auth/login", data={"username": qb["user"], "password": qb["password"]},
                       timeout=5, allow_redirects=False)
            return (r.status_code == 200 and r.text.strip() == "Ok." and
                    s.get(base + "/app/webapiVersion", timeout=5, allow_redirects=False).status_code == 200)
    except (requests.RequestException, ValueError):
        return False


def provision(old, payload, fetch, vertex_client, verify):
    cfg = copy.deepcopy(old)
    action = payload["action"]
    if action not in ("install", "deploy", "inject", "sync", "check"):
        raise Invalid("action")
    sid, ip = str(payload["server_id"]), payload["ip"]
    servers = cfg.get("servers", [])
    if len(servers) > 1:
        raise Invalid("multi")
    srv = servers[0] if servers else {}
    if str(srv.get("master_server_id") or sid) != sid or (srv.get("ip") or ip) != ip:
        raise Invalid("identity")
    pwd = payload.get("password")
    if not cfg.get("admin_password_hash") and not cfg.get("admin_password"):
        if not pwd and action != "check":
            raise Invalid("password")
        if pwd and action != "check":
            cfg["admin_password_hash"] = generate_password_hash(pwd)
    password_ok = bool(pwd and verify(cfg.get("admin_password_hash") or cfg.get("admin_password"), pwd))
    if action != "check":
        cfg.setdefault("monitor_only", True)
    report = {"protocol": 1, "bound": False, "fresh": False, "password_ok": password_ok,
              "monitor_only": bool(cfg.get("monitor_only", False)), "qb": False,
              "vertex": False, "client": False}
    if action == "install":
        return cfg, report
    if action in ("deploy", "inject"):
        cfg.update(master_api_url=payload["url"], master_api_key=payload["key"])
    if cfg.get("master_api_key"):
        u = urlsplit(cfg.get("master_api_url", ""))
        if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment:
            raise Invalid("https")
        try:
            instances = fetch(cfg)
        except Exception:
            raise Invalid("master") from None
        if len(instances) != 1 or str(instances[0].get("id")) != sid or instances[0].get("ip") != ip:
            raise Invalid("scope")
        instance = instances[0]
        report.update(bound=True, fresh=instance.get("status_available") is True)
        if action != "check":
            srv.update(master_server_id=sid, ip=ip, name=instance["name"])
            cfg["servers"] = [srv]
        elif not servers or str(srv.get("master_server_id")) != sid:
            raise Invalid("identity")
    elif action != "check":
        raise Invalid("master")
    pt = payload.get("pt") or {}
    refresh = action in ("deploy", "sync") or (action == "inject" and not srv.get("qb_config"))
    if refresh and pt:
        qb, vt = pt.get("qb") or {}, pt.get("vertex") or {}
        if qb.get("host") != ip or urlsplit(vt.get("api_url", "")).hostname != ip:
            raise Invalid("identity")
        srv["qb_config"] = {**srv.get("qb_config", {}), **qb}
        merged = {**cfg.get("vertex_config", {}), **srv.get("vertex_config", {}), **vt}
        merged.pop("connect_sid", None)
        cfg["vertex_config"] = srv["vertex_config"] = merged
        cfg["qb_config"] = srv["qb_config"]
        srv["pt_config_updated_at"] = pt.get("log_created_at", "")
        srv["pt_config_source"] = pt.get("source", "")
    elif action == "sync":
        raise Invalid("pt")
    qb = srv.get("qb_config") or cfg.get("qb_config") or {}
    vt = srv.get("vertex_config") or cfg.get("vertex_config") or {}
    report["qb"] = qb_online(qb)
    if vt.get("api_url"):
        try:
            found = vertex_client({"vertex_config": vt}).list_active_downloader_for_ip(
                qb.get("host") or ip, qb.get("port"))
            report["vertex"] = "diagnostics" in found and "登录失败" not in found.get("reason", "")
            cid = found.get("client_id")
            report["client"] = bool(cid)
            report["vertex"] |= bool(cid)
            if refresh and cid:
                srv["client_id"] = str(cid)
                srv["vertex_client_id_status"] = "已自动识别"
        except Exception:
            pass  # A temporarily offline PT service is reported, never treated as ready.
    if action != "check" and (not report["qb"] or not report["client"]):
        cfg["monitor_only"] = True
    return cfg, report


def main(path, stream, fetch, vertex_client, verify):
    try:
        old = {}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                old = json.load(f)
        payload = json.load(stream)
        cfg, report = provision(old, payload, fetch, vertex_client, verify)
        if payload["action"] != "check":
            atomic_save(path, cfg)
        print(json.dumps(report))
    except Invalid as exc:
        print(json.dumps({"error": str(exc)}))
        return 2
    except Exception:
        print(json.dumps({"error": "config"}))
        return 2
    return 0
