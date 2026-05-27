#!/usr/bin/env python3
import sys, json, time, socket, argparse
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
requests.packages.urllib3.disable_warnings()

parser = argparse.ArgumentParser()
parser.add_argument("targets", help="targets csv file")
parser.add_argument("output", help="output file")
parser.add_argument("--proxy", default=None)
parser.add_argument("--workers", type=int, default=20)
parser.add_argument("--timeout", type=float, default=5.0)
parser.add_argument("--rate", type=float, default=0, help="delay between reqs per domain (sec)")
parser.add_argument("--verbose", action="store_true")
parser.add_argument("--dump-schema", action="store_true")
args = parser.parse_args()

raw = [l.split(",")[0].strip() for l in open(args.targets) if l.strip()]
targets = list(dict.fromkeys(t for t in raw if t))
if args.verbose:
    print(f"[*] {len(raw)} lignes -> {len(targets)} targets uniques")

out = open(args.output, "a+")
proxies = {"http": args.proxy, "https": args.proxy} if args.proxy else None
domain_last_req = {}

ENDPOINTS = [
    "graphql", "graphiql", "graphql/console", "graphiql.php", "graphql.php",
    "api/graphql", "api/graphiql", "v1/graphql", "v2/graphql", "v3/graphql",
    "v1/graphiql", "query", "api/query", "graph", "gql", "playground",
    "altair", "explorer", "api/graph", "api/v1/graphql", "api/v2/graphql",
]

HEADERS_JSON = {"Content-Type": "application/json", "Accept": "application/json"}
PROBE = json.dumps({"query": "{__typename}"})
PROBE_INVALID = json.dumps({"query": "{invalidfieldzzzz}"})
INTROSPECT_FULL = json.dumps({"query": "{ __schema { queryType { name } types { name fields { name type { name kind } } } } }"})
BATCH_PROBE = json.dumps([{"query": "{__typename}"}, {"query": "{__typename}"}])

GRAPHQL_SIGNALS = ["__typename", '"data"', '"errors"', "graphql", "GraphQL"]
WAF_SIGNALS = ["forbidden", "blocked", "access denied", "cloudflare", "waf"]
ERROR_SIGNALS = ["Syntax Error", "Cannot query field", "Did you mean", "parse error", "unexpected token"]
IDE_SIGNALS = ["GraphiQL", "GraphQL Playground", "Altair GraphQL", "apollo-sandbox"]

def rate_limit(domain):
    if args.rate <= 0:
        return
    last = domain_last_req.get(domain, 0)
    wait = args.rate - (time.time() - last)
    if wait > 0:
        time.sleep(wait)
    domain_last_req[domain] = time.time()

def resolve(target):
    try:
        host = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        socket.getaddrinfo(host, None)
        return True
    except socket.gaierror:
        return False

def req(method, url, data=None, params=None, retries=2):
    for attempt in range(retries):
        try:
            if method == "GET":
                return requests.get(url, params=params, headers=HEADERS_JSON,
                                    allow_redirects=False, timeout=args.timeout,
                                    verify=False, proxies=proxies)
            elif method == "POST":
                return requests.post(url, data=data, headers=HEADERS_JSON,
                                     allow_redirects=False, timeout=args.timeout,
                                     verify=False, proxies=proxies)
            elif method == "OPTIONS":
                return requests.options(url, headers=HEADERS_JSON,
                                        allow_redirects=False, timeout=args.timeout,
                                        verify=False, proxies=proxies)
        except (requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout):
            wait = 2 ** attempt
            if args.verbose:
                print(f"  timeout {url} retry {attempt+1} (wait {wait}s)")
            time.sleep(wait)
        except (requests.exceptions.ConnectionError, requests.exceptions.SSLError):
            break
    return None

def is_graphql(r):
    if r is None:
        return False, None
    ct = r.headers.get("Content-Type", "")
    if "application/graphql+json" in ct:
        return True, "content-type header"
    body = r.text
    for s in ERROR_SIGNALS:
        if s in body:
            return True, f"error signal: {s}"
    try:
        j = r.json()
        if "data" in j or "errors" in j:
            return True, "json data/errors key"
    except:
        pass
    for s in GRAPHQL_SIGNALS:
        if s in body:
            return True, f"body signal: {s}"
    return False, None

def is_ide(r):
    if r is None:
        return False
    return any(s in r.text for s in IDE_SIGNALS)

def is_waf(r):
    if r is None:
        return False
    return r.status_code in (403, 429) or any(s in r.text.lower() for s in WAF_SIGNALS)

def check_batching(url):
    r = req("POST", url, data=BATCH_PROBE)
    if r is None:
        return False
    try:
        j = r.json()
        return isinstance(j, list)
    except:
        return False

def dump_schema(url, method):
    if method == "GET":
        r = req("GET", url, params={"query": json.loads(INTROSPECT_FULL)["query"]})
    else:
        r = req("POST", url, data=INTROSPECT_FULL)
    if r is None:
        return None
    try:
        j = r.json()
        if "data" in j and j["data"]:
            return j
    except:
        pass
    return None

def check_introspection(url, method):
    query = '{"query":"{__schema{queryType{name}}}"}'
    if method == "GET":
        r = req("GET", url, params={"query": "{__schema{queryType{name}}}"})
    else:
        r = req("POST", url, data=query)
    if r is None:
        return False
    try:
        j = r.json()
        return "data" in j and j["data"] is not None
    except:
        return False

def probe(target, endpoint):
    domain = target.replace("https://", "").replace("http://", "").split("/")[0]
    rate_limit(domain)
    url = f"{target.rstrip('/')}/{endpoint}"
    found = []

    for method, data, params in [
        ("GET", None, {"query": "{__typename}"}),
        ("POST", PROBE, None),
        ("PUT", PROBE, None),
    ]:
        r = req(method, url, data=data, params=params)
        if r is None:
            continue
        detected, reason = is_graphql(r)
        if not detected:
            r2 = req("POST", url, data=PROBE_INVALID)
            detected, reason = is_graphql(r2)
            if detected:
                reason = f"error-based ({reason})"
        waf = is_waf(r)
        ide = is_ide(r)
        if detected:
            found.append((url, method, r.status_code, reason, waf, ide))
        elif args.verbose:
            print(f"  [-] {method} {url} -> {r.status_code if r else 'no resp'}")

    if not found:
        r_opts = req("OPTIONS", url)
        if r_opts and "graphql" in r_opts.headers.get("Allow", "").lower():
            found.append((url, "OPTIONS", r_opts.status_code, "Allow header", False, False))

    return found

stats = {"targets": 0, "found": 0, "introspection": 0, "batching": 0, "ide": 0, "waf": 0}

tasks = []
for t in targets:
    if not resolve(t):
        if args.verbose:
            print(f"  [!] DNS fail: {t}")
        continue
    stats["targets"] += 1
    for e in ENDPOINTS:
        tasks.append((t, e))

with ThreadPoolExecutor(max_workers=args.workers) as ex:
    futures = {ex.submit(probe, t, e): (t, e) for t, e in tasks}
    for f in as_completed(futures):
        results = f.result()
        for url, method, status, reason, waf, ide in results:
            stats["found"] += 1
            intro = check_introspection(url, method)
            batching = check_batching(url) if method == "POST" else False
            if intro:
                stats["introspection"] += 1
            if batching:
                stats["batching"] += 1
            if ide:
                stats["ide"] += 1
            if waf:
                stats["waf"] += 1

            flags = []
            if intro:
                flags.append("introspection")
            if batching:
                flags.append("batching")
            if ide:
                flags.append("ide-exposed")
            if waf:
                flags.append("waf")
            flag_str = " [" + ", ".join(flags) + "]" if flags else ""
            print(f"[{method}] {url} (HTTP {status}) <- {reason}{flag_str}")
            out.write(f"{url},{method},{status},{reason},{','.join(flags)}\n")
            out.flush()

            if args.dump_schema and intro:
                schema = dump_schema(url, method)
                if schema:
                    schema_file = url.replace("://", "_").replace("/", "_") + ".json"
                    with open(schema_file, "w") as sf:
                        json.dump(schema, sf, indent=2)
                    print(f"  [+] schema dump -> {schema_file}")

out.close()
print(f"\n[*] {stats['targets']} targets | {stats['found']} endpoints | "
      f"{stats['introspection']} introspection | {stats['batching']} batching | "
      f"{stats['ide']} IDE | {stats['waf']} WAF")
