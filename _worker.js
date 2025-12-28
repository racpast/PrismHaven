const MAIN_TARGET = "wallhaven.cc";
const SUBDOMAINS = ["th", "w", "static"];

const FAKE_INDEX_HTML = `<!DOCTYPE html><html><head><title>Welcome to nginx!</title><style>html{color-scheme:light dark;}body{width:35em;margin:0 auto;font-family:Tahoma,Verdana,Arial,sans-serif;}</style></head><body><h1>Welcome to nginx!</h1><p>If you see this page, the nginx web server is successfully installed and working. Further configuration is required.</p><p>For online documentation and support please refer to <a href="http://nginx.org/">nginx.org</a>.<br/>Commercial support is available at <a href="http://nginx.com/">nginx.com</a>.</p><p><em>Thank you for using nginx.</em></p></body></html>`;
const ACCESS_DENIED_HTML = `<html><head><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1></center><hr><center>nginx</center></body></html>`;

export default {
    async fetch(request, env, ctx) {
        const country = request.cf?.country;
        if (country && country !== 'CN') {
            return new Response(ACCESS_DENIED_HTML, { status: 403, headers: { 'Content-Type': 'text/html' } });
        }

        const url = new URL(request.url);
        const currentHost = url.hostname;

        let currentProxyRoot = currentHost;
        let upstreamSubdomain = "";

        for (const sub of SUBDOMAINS) {
            if (currentHost.startsWith(sub + ".")) {
                upstreamSubdomain = sub;
                currentProxyRoot = currentHost.slice(sub.length + 1); 
                break;
            }
        }

        const targetHost = upstreamSubdomain ? `${upstreamSubdomain}.${MAIN_TARGET}` : MAIN_TARGET;

        if (!targetHost) return new Response(FAKE_INDEX_HTML, { headers: { 'content-type': 'text/html' }});

        const targetUrl = `https://${targetHost}${url.pathname}${url.search}`;
        const REPLACEMENT_RULES = [
            {
                search: new RegExp(MAIN_TARGET.replace(/\./g, '\\.'), 'g'),
                replace: currentProxyRoot
            },
            ...SUBDOMAINS.map(sub => ({
                search: new RegExp(`${sub}\\.${MAIN_TARGET}`.replace(/\./g, '\\.'), 'g'),
                replace: `${sub}.${currentProxyRoot}`
            }))
        ];

        if (request.method === 'OPTIONS') {
            return new Response(null, {
                status: 204,
                headers: {
                    'Access-Control-Allow-Origin': '*',
                    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
                    'Access-Control-Allow-Headers': request.headers.get('Access-Control-Request-Headers') || '*',
                    'Access-Control-Max-Age': '86400'
                }
            });
        }

        const reqHeaders = new Headers(request.headers);
        reqHeaders.set('Host', targetHost);
        reqHeaders.set('Referer', `https://${MAIN_TARGET}/`);
        reqHeaders.set('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36');

        ['X-Real-IP', 'X-Forwarded-Proto', 'CF-Connecting-IP'].forEach(h => reqHeaders.delete(h));

        let reqBody = request.body;
        const reqContentType = reqHeaders.get('Content-Type') || '';
        if (request.method !== 'GET' && request.method !== 'HEAD') {
            if (reqContentType.includes('application/x-www-form-urlencoded') || 
                reqContentType.includes('application/json') ||
                reqContentType.includes('text/')) {
                
                try {
                    let bodyText = await request.text();
                    const reverseProxyRegex = new RegExp(currentProxyRoot.replace(/\./g, '\\.'), 'g');
                    bodyText = bodyText.replace(reverseProxyRegex, MAIN_TARGET);
                    reqBody = bodyText;
                } catch (e) {
                    reqBody = request.body; 
                }
            }
        }

        let response;
        try {
            response = await fetch(targetUrl, {
                method: request.method,
                headers: reqHeaders,
                body: reqBody,
                redirect: 'manual'
            });
        } catch (e) {
            return new Response(`Upstream Error: ${e.message}`, { status: 502 });
        }

        const resHeaders = new Headers(response.headers);
        const resContentType = (resHeaders.get('Content-Type') || '').toLowerCase();

        ['Content-Security-Policy', 'Content-Security-Policy-Report-Only', 'X-Frame-Options', 'Strict-Transport-Security'].forEach(h => resHeaders.delete(h));
        resHeaders.set('Access-Control-Allow-Origin', '*');
        resHeaders.set('Access-Control-Allow-Credentials', 'true');

        if (resHeaders.has('Set-Cookie')) {
            const cookies = resHeaders.getSetCookie();
            resHeaders.delete('Set-Cookie');
            for (let cookie of cookies) {
                let newCookie = cookie.replace(/Domain=[^;]+(?=;|$)/i, `Domain=${currentHost}`);
                newCookie = newCookie.replace(/SameSite=Strict/i, 'SameSite=Lax');
                resHeaders.append('Set-Cookie', newCookie);
            }
        }

        const location = resHeaders.get('Location');
        if (location) {
            let newLocation = location;
            REPLACEMENT_RULES.forEach(rule => newLocation = newLocation.replace(rule.search, rule.replace));
            resHeaders.set('Location', newLocation);
            if (newLocation.startsWith('http://')) {
                resHeaders.set('Location', newLocation.replace('http://', 'https://'));
            }
        }

        const isText = resContentType.includes('text/') || 
                       resContentType.includes('javascript') || 
                       resContentType.includes('json') || 
                       resContentType.includes('xml') ||
                       resContentType.includes('application/x-javascript');

        if (isText) {
            let bodyText = await response.text();
            REPLACEMENT_RULES.forEach(rule => bodyText = bodyText.replace(rule.search, rule.replace));
            if (resContentType.includes('html')) {
                bodyText = bodyText.replace(/\s+integrity="[^"]*"/g, '');
            }

            return new Response(bodyText, {
                status: response.status,
                headers: resHeaders
            });
        }

        return new Response(response.body, {
            status: response.status,
            headers: resHeaders
        });
    }
};
