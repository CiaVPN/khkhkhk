# -*- coding: utf-8 -*-
"""Android bridge for BMT Remote. Connection secrets stay in process memory only."""
import json
import threading
import bmt_remote

_lock = threading.RLock()
_controller = None


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def connect(code, name=""):
    global _controller
    with _lock:
        if _controller is not None:
            try:
                _controller.disconnect()
            except Exception:
                pass
        ctl = bmt_remote.Controller(
            store=None,
            open_url=lambda _url: True,
            log_path=None,
        )
        try:
            ctl.connect(str(code or ""), name=str(name or ""), remember=False, port=0)
        except Exception:
            try:
                ctl.disconnect()
            except Exception:
                pass
            raise
        _controller = ctl
        return _json({"ok": True, "port": ctl.port, "name": ctl.name})


def snapshot():
    with _lock:
        ctl = _controller
        if ctl is None:
            snap = {"state": "idle", "reason": "", "detail": "", "route": "",
                    "streams": 0, "rx": 0, "tx": 0, "port": 0}
            level, message = ("idle", "قطع")
        else:
            snap = ctl.snapshot()
            level, message = ctl.status_text(snap)
        snap["level"] = level
        snap["message"] = message
        return _json(snap)


def logs():
    with _lock:
        if _controller is None:
            return _json([])
        return _json(list(_controller.log_lines)[-80:])


def open_portal():
    with _lock:
        if _controller is None:
            raise RuntimeError("ابتدا اتصال را برقرار کنید.")
        url, _opened = _controller.open_portal()
        return _json({"url": url})


def disconnect():
    global _controller
    with _lock:
        ctl, _controller = _controller, None
        if ctl is not None:
            ctl.disconnect()
        return _json({"ok": True})
