# Public demo

`aegis demo` serves one page where anyone can watch AEGIS scan the built-in sample school site and read the report. It is a separate app from the dashboard.

**Safety**
- Visitors choose only "weak" or "repaired". No address, login or text is accepted, so nobody can point it at another site.
- The sample site starts for one scan on 127.0.0.1 and a random port, then stops. It is never reachable from outside.
- One scan runs at a time. Visitors who ask during a scan watch the same one. A scan is stopped after 15 minutes (`AEGIS_DEMO_MAX_SECONDS`).
- Nothing is written to disk and nothing about visitors is kept. Results disappear when the server restarts.
- The dashboard and its API are not part of this app. Do not put `aegis serve` on the internet.

**Put it online (Render, free plan)**
Open https://render.com/deploy?repo=https://github.com/sivaramanrajamanickam/AEGIS_Defender/tree/public-demo , sign in, and press **Deploy Blueprint**. Settings are in `render.yaml`, the image in `Dockerfile.demo`.
The free plan sleeps after 15 minutes without visitors and takes about a minute to wake. New versions go online only when you press **Manual Deploy**.

**Try it on your computer:** `aegis demo`, then open http://127.0.0.1:8090

**Limits:** the browser-only check (`xss:runtime`) is reported as "Not tested", because the free server is too small for a browser. Run `aegis selftest` for that one.
