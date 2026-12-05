import os
import sys
import time
import threading
import socket

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.abspath(os.path.join(BASE_DIR, ".."))
for p in (BASE_DIR, ROOT_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import desktop_app as core


def _pick_free_port(host="127.0.0.1", preferred=18636):
    for port in (preferred, 18637, 18638, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, port))
                return s.getsockname()[1]
            except OSError:
                continue
    return preferred


def _start_backend_server(host="127.0.0.1", port=18636):
    # Ensure templates path is resolved cleanly inside APK bundle
    tpl_dir = os.path.join(BASE_DIR, "templates")
    if os.path.isdir(tpl_dir):
        core.TEMPLATES_DIR = tpl_dir

    def _runner():
        core.run_server(host=host, port=port)

    t = threading.Thread(target=_runner, daemon=True, name="AlftematBackendThread")
    t.start()
    time.sleep(0.45)
    return f"http://{host}:{port}/"


def _launch_android_webview(url: str) -> bool:
    try:
        from jnius import autoclass
        from android.runnable import run_on_ui_thread

        PythonActivity = autoclass("org.kivy.android.PythonActivity")
        WebView = autoclass("android.webkit.WebView")
        WebViewClient = autoclass("android.webkit.WebViewClient")
        WebChromeClient = autoclass("android.webkit.WebChromeClient")
        LayoutParams = autoclass("android.view.ViewGroup$LayoutParams")
        Color = autoclass("android.graphics.Color")

        activity = PythonActivity.mActivity

        @run_on_ui_thread
        def _create_view():
            wv = WebView(activity)
            wv.setBackgroundColor(Color.parseColor("#060913"))
            settings = wv.getSettings()
            settings.setJavaScriptEnabled(True)
            settings.setDomStorageEnabled(True)
            settings.setDatabaseEnabled(True)
            settings.setMixedContentMode(0)
            settings.setUseWideViewPort(True)
            settings.setLoadWithOverviewMode(True)
            wv.setWebViewClient(WebViewClient())
            wv.setWebChromeClient(WebChromeClient())
            activity.setContentView(wv, LayoutParams(-1, -1))
            wv.loadUrl(url)

        _create_view()
        while True:
            time.sleep(1)
    except Exception:
        return False


def main():
    port = _pick_free_port("127.0.0.1", 18636)
    url = _start_backend_server("127.0.0.1", port)
    if not _launch_android_webview(url):
        # Fallback when tested outside an Android activity
        while True:
            time.sleep(1)


if __name__ == "__main__":
    main()
