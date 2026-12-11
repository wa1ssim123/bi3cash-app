/*! coi-serviceworker v0.1.7 - Guido Zuidhof and contributors, licensed under MIT */
/*! Bi3Cash hardened build — SW version 10.7.1 (2026-12-11).
    Root cause of the Safari white-page bug ("FetchEvent.respondWith received
    an error: Returned response is null"): the stock handler ended its chain
    with `.catch((e) => console.error(e))`, so whenever the COI re-fetch
    failed, respondWith resolved to `undefined` and Safari refused to render
    the page at all. In this build NO code path can hand respondWith a null,
    undefined or rejected value: the COI path runs first; on ANY failure the
    handler falls back to a plain network fetch of the original request; if
    the network itself is down it returns an explicit network-error
    Response — a valid Response object, never null. The version marker below
    also guarantees the file bytes differ from the previous build, so
    browsers pick the fixed worker up on the next visit (skipWaiting +
    clients.claim make it take over immediately). */
const BI3CASH_SW_VERSION = "10.7.1";
let coepCredentialless = false;
if (typeof window === 'undefined') {
    self.addEventListener("install", () => self.skipWaiting());
    self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

    self.addEventListener("message", (ev) => {
        if (!ev.data) {
            return;
        } else if (ev.data.type === "deregister") {
            self.registration
                .unregister()
                .then(() => {
                    return self.clients.matchAll();
                })
                .then(clients => {
                    clients.forEach((client) => client.navigate(client.url));
                });
        } else if (ev.data.type === "coepCredentialless") {
            coepCredentialless = ev.data.value;
        }
    });

    self.addEventListener("fetch", function (event) {
        const r = event.request;
        // Bi3Cash patch (2026-12-09): never intercept cross-origin requests
        // (e.g. Supabase API calls). Re-fetching a cross-origin CORS request
        // inside a service worker and re-serving the rebuilt response fails
        // in Chrome (POST and GET both die with "Failed to fetch"), which
        // silently broke sign-in/sign-up. The COOP/COEP injection only
        // matters for same-origin documents, workers and assets; under COEP
        // credentialless, direct cross-origin CORS calls work as-is.
        let sameOrigin = false;
        try {
            sameOrigin = new URL(r.url).origin === self.location.origin;
        } catch (e) {
            // Unparsable URL: do not intercept, let the browser handle it.
            return;
        }
        if (!sameOrigin) {
            return;
        }
        if (r.cache === "only-if-cached" && r.mode !== "same-origin") {
            return;
        }

        const request = (coepCredentialless && r.mode === "no-cors")
            ? new Request(r, {
                credentials: "omit",
            })
            : r;
        // Clone the original request BEFORE the COI fetch consumes it, so
        // the fallback below can still be issued if the COI path fails.
        let fallbackRequest = null;
        try {
            fallbackRequest = r.clone();
        } catch (e) {
            fallbackRequest = null;
        }
        event.respondWith(
            (async () => {
                try {
                    const response = await fetch(request);
                    if (response.status === 0) {
                        return response;
                    }

                    const newHeaders = new Headers(response.headers);
                    newHeaders.set("Cross-Origin-Embedder-Policy",
                        coepCredentialless ? "credentialless" : "require-corp"
                    );
                    if (!coepCredentialless) {
                        newHeaders.set("Cross-Origin-Resource-Policy", "cross-origin");
                    }
                    newHeaders.set("Cross-Origin-Opener-Policy", "same-origin");

                    return new Response(response.body, {
                        status: response.status,
                        statusText: response.statusText,
                        headers: newHeaders,
                    });
                } catch (e) {
                    // Bi3Cash hardening (v10.7.1): never let respondWith
                    // resolve to undefined. Fall back to a plain network
                    // fetch of the original request — this one load loses
                    // the injected COI headers but the page LOADS (the
                    // page-side guard reloads into isolation afterwards).
                    // If the network itself is down, return an explicit
                    // network-error Response: valid, and not null.
                    console.error("[coi-sw " + BI3CASH_SW_VERSION + "] COI re-fetch failed, plain-fetch fallback:", e);
                    try {
                        return await fetch(fallbackRequest || r);
                    } catch (e2) {
                        console.error("[coi-sw " + BI3CASH_SW_VERSION + "] plain fetch failed too:", e2);
                        return Response.error();
                    }
                }
            })()
        );
    });

} else {
    (() => {
        const reloadedBySelf = window.sessionStorage.getItem("coiReloadedBySelf");
        window.sessionStorage.removeItem("coiReloadedBySelf");
        const coepDegrading = (reloadedBySelf == "coepdegrade");

        // You can customize the behavior of this script through a global `coi` variable.
        const coi = {
            shouldRegister: () => !reloadedBySelf,
            shouldDeregister: () => false,
            coepCredentialless: () => true,
            coepDegrade: () => true,
            doReload: () => window.location.reload(),
            quiet: false,
            ...window.coi
        };

        const n = navigator;
        const controlling = n.serviceWorker && n.serviceWorker.controller;

        // Record the failure if the page is served by serviceWorker.
        if (controlling && !window.crossOriginIsolated) {
            window.sessionStorage.setItem("coiCoepHasFailed", "true");
        }
        const coepHasFailed = window.sessionStorage.getItem("coiCoepHasFailed");

        if (controlling) {
            // Reload only on the first failure.
            const reloadToDegrade = coi.coepDegrade() && !(
                coepDegrading || window.crossOriginIsolated
            );
            n.serviceWorker.controller.postMessage({
                type: "coepCredentialless",
                value: (reloadToDegrade || coepHasFailed && coi.coepDegrade())
                    ? false
                    : coi.coepCredentialless(),
            });
            if (reloadToDegrade) {
                !coi.quiet && console.log("Reloading page to degrade COEP.");
                window.sessionStorage.setItem("coiReloadedBySelf", "coepdegrade");
                coi.doReload("coepdegrade");
            }

            if (coi.shouldDeregister()) {
                n.serviceWorker.controller.postMessage({ type: "deregister" });
            }
        }

        // If we're already coi: do nothing. Perhaps it's due to this script doing its job, or COOP/COEP are
        // already set from the origin server. Also if the browser has no notion of crossOriginIsolated, just give up here.
        if (window.crossOriginIsolated !== false || !coi.shouldRegister()) return;

        if (!window.isSecureContext) {
            !coi.quiet && console.log("COOP/COEP Service Worker not registered, a secure context is required.");
            return;
        }

        // In some environments (e.g. Firefox private mode) this won't be available
        if (!n.serviceWorker) {
            !coi.quiet && console.error("COOP/COEP Service Worker not registered, perhaps due to private mode.");
            return;
        }

        n.serviceWorker.register(window.document.currentScript.src).then(
            (registration) => {
                !coi.quiet && console.log("COOP/COEP Service Worker registered", registration.scope);

                registration.addEventListener("updatefound", () => {
                    !coi.quiet && console.log("Reloading page to make use of updated COOP/COEP Service Worker.");
                    window.sessionStorage.setItem("coiReloadedBySelf", "updatefound");
                    coi.doReload();
                });

                // If the registration is active, but it's not controlling the page
                if (registration.active && !n.serviceWorker.controller) {
                    !coi.quiet && console.log("Reloading page to make use of COOP/COEP Service Worker.");
                    window.sessionStorage.setItem("coiReloadedBySelf", "notcontrolling");
                    coi.doReload();
                }
            },
            (err) => {
                !coi.quiet && console.error("COOP/COEP Service Worker failed to register:", err);
            }
        );
    })();
}
