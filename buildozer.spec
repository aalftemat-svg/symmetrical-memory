[app]
title = ALFTEMAT PRO
package.name = alftematb636
package.domain = org.alftemat.b636

source.dir = android_app
source.include_exts = py,png,jpg,kv,atlas,html,css,js,json
version = 2.9.0

requirements = python3,flask,werkzeug,requests,pyjnius,android,certifi,charset-normalizer,idna,urllib3,click,itsdangerous,jinja2,markupsafe,blinker

orientation = portrait
fullscreen = 0
android.permissions = INTERNET,ACCESS_NETWORK_STATE,ACCESS_WIFI_STATE
android.api = 34
android.minapi = 24
android.ndk = 25b
android.accept_sdk_license = True
android.archs = arm64-v8a,armeabi-v7a

[buildozer]
log_level = 2
warn_on_root = 1
