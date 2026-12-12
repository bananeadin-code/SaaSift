# Case study: auditing two production SaaS applications

This document describes how SaaSift was used to audit two SaaS applications in production, what the scans revealed, and how each finding shaped the design of the tool. Both applications belong to the author, and every scan was run with explicit rate limiting (`-rate 10`). Domain names, bucket names, hostnames and exact response sizes that could identify the applications have been removed or rounded.

The goal of this study is not only to show results, but to show the reasoning behind them. Most of SaaSift's distinctive features did not come from a feature list. They came from real responses that a naive scanner would have misread.

## The targets

App A is a SaaS product built with React. Its frontend is a single-page application stored in an Amazon S3 bucket and served through CloudFront, and its backend is a separate API on its own subdomain.

App B is a smaller site with a similar hosting setup, also S3 behind CloudFront, but with two differences that turned out to matter: an AWS WAF in front of it, and a frontend that loads no external JavaScript bundles at all.

## App A: when every path exists

The first scan of App A used SaaSift's built-in wordlist of around 200 paths and no calibration. It returned roughly 210 results, almost one for every path requested. Read literally, the output suggested an exposed `.env` file, an accessible administration panel, Swagger documentation, Spring Boot actuator endpoints and a public `.git` directory, all in the same application.

None of that was true. Looking at the response fingerprints instead of the status codes told a different story: almost every result was one of two responses repeated over and over.

The first was a `200` with a `text/html` body of about 7.6 KB, the same every time. This is the `index.html` of the React application. CloudFront was configured, as is usual for single-page applications, to serve it for any route, so that a URL like `/dashboard` can be handled by the client-side router. The side effect is that every path appears to exist.

The second was a `403` with an XML body of 111 bytes. This is the `AccessDenied` response from S3. When a bucket does not allow listing its contents, S3 answers `403` instead of `404` for objects that do not exist, precisely so that it does not reveal which files are present. A scanner that reads `403` as "exists but forbidden" will report every missing file as a protected one.

### A detail that changed the design

The obvious hypothesis was that paths with a dot went to S3 and paths without one went to the application. The data contradicted it. `/.env` returned the S3 `403`, but `/.git/HEAD`, `/.aws/credentials` and `/Dockerfile` returned the application's `index.html`.

The rule CloudFront actually applied was based on the extension of the last path segment, not on the presence of a dot anywhere in the path. `HEAD` and `Dockerfile` have no extension, so they were routed to the application. This observation became the core of SaaSift's calibration: the "shape" of a path is defined by its directory and the extension of its last segment, and each shape is calibrated separately by requesting a random path with the same shape. Had calibration been based on a simpler rule, `/.git/HEAD` would have been reported as an exposed Git repository.

### Separating signal from noise

Once the two "not found" fingerprints were understood, the interesting results were the ones that did not match either. `robots.txt` and `sitemap.xml` were real files with their own content types. More subtly, `/login` and `/status` returned `text/html` with a `200`, exactly like the application shell, but with a different size and word count. They were prerendered pages generated at build time. A filter that simply discarded every HTML response would have hidden them. Comparing the full fingerprint, and not only the content type, kept them.

A third pattern appeared under `/api/`. Every path in that directory, whether it existed or not, returned a `302` redirect to the API subdomain. These redirects proved nothing about the endpoints themselves, but they revealed where the backend lived, which became the next target. They also showed that calibration needed to consider the directory as part of a path's shape: a random path under `/api/` produces the same redirect, so the redirects are filtered once the directory is calibrated. Because the redirect body contains the requested URL, its size varies from path to path, which is why a fingerprint also matches when the word and line counts are equal even if the size differs slightly.

| | Results |
|---|---|
| Without calibration | about 210 |
| With calibration | 4 (`robots.txt`, `sitemap.xml`, and the two prerendered pages) |

## Discovery: more data is not always more information

The next version of SaaSift read `robots.txt` and `sitemap.xml` before scanning, and added the paths they declared to the queue. On App A this produced the opposite of the intended effect. The sitemap listed around 500 URLs, most of them programmatically generated landing pages, one for each combination of industry and city. SaaSift requested them all, they all existed, and the scan reported nearly 500 findings.

Those pages were real, but they were not findings. A page the owner deliberately published for search engines tells an auditor nothing new. What the sitemap does reveal is the structure of the site, so SaaSift was changed to extract only the directories that contain the listed URLs. That was still not enough, because the sitemap contained nested pages: an industry page and, inside it, one page per city. The intermediate directory was itself a published page. The final rule keeps only the directories that the sitemap does not list as pages. On App A, around 500 URLs reduced to a single directory worth scanning.

`robots.txt` turned out to be more valuable. Its `Disallow` entries are, by definition, paths the owner prefers search engines not to index, and on App A it revealed a registration route that no generic wordlist contained.

## App B: firewalls and hidden files

The first scan of App B reported four identical `403` responses, about 900 bytes of HTML each, for `/.env`, `/.env.production`, `/.env.development` and `/.aws/credentials`. Calibration had not filtered them, which pointed to a gap in the design.

The first explanation considered was a common server rule that denies access to any hidden file. SaaSift's calibration probe for `/.env` was a random name ending in `.env`, which is not a hidden file and would not trigger such a rule. Hidden files were added as their own dimension of a path's shape, with probes that also start with a dot.

The four results remained after that change, so the problem was something else. A manual check settled it. A random hidden path returned the 111-byte S3 `AccessDenied`, and so did a random file ending in `.env`, but `/.env` itself returned the 900-byte page. The firewall was blocking specific sensitive names rather than a pattern. Behind it, S3 would have answered the same as for any other missing file.

This is a case where no calibration can decide on its own whether the file exists, and SaaSift should not pretend otherwise. What it can do is explain the response. It now recognizes the block pages of the most common firewalls and content delivery networks, and these four results are reported as blocked by AWS CloudFront/WAF instead of as protected files. For the owner, that is useful information in itself: the firewall rules for sensitive files are in place and working.

## Reading the frontend

SaaSift's frontend analysis downloads the main page, finds the scripts it loads and inspects them. On App A it found the main bundle under its hashed name, which no wordlist could have guessed, and tested whether its source map was publicly available. It was not. The bundle contained no credentials. It did reference around 40 authentication endpoints and the API subdomain. That is not a vulnerability, since the frontend must know the endpoints it calls, but it is the most complete map of the application's attack surface an outsider can obtain, and it is better for the owner to see it first.

On App B the analysis initially reported zero scripts. The page loaded no external bundles, which was correct, but it did contain three inline scripts, and SaaSift was not inspecting the page itself. Inline configuration is a common place for runtime settings, analytics keys and, occasionally, credentials that should not be there. SaaSift now applies the same secret, endpoint and host analysis to the main page as it does to external scripts. On App B the inline scripts held nothing sensitive.

## The backend and the cloud

Scanning the API subdomain directly produced a clean result, because the API answers with real `404` responses for missing routes. Two endpoints stood out. The administration endpoint answered `401`, which confirms that it exists and requires authentication. The health check answered publicly with the status of the API and the database. It did not reveal versions or internal names, but it suggested that every unauthenticated request triggered a database query, which makes it an inexpensive way to put load on the database. Caching the result for a few seconds, or rate limiting the endpoint, was recommended.

A smaller observation concerned the difference between `401` and `404`. Because protected routes answer `401` and missing routes answer `404`, an unauthenticated visitor can tell which protected routes exist. Some APIs return `404` for both when there is no session. This is a low-severity hardening choice rather than a flaw.

Finally, the cloud storage checks confirmed that the S3 bucket behind App A's frontend does not allow public listing, and that neither application's frontend references any other bucket or database.

## What changed in the applications

Neither application exposed source maps, credentials in the frontend, sensitive files or public storage, which is the best outcome an audit like this can have. The audit did lead to one visible change: App A now publishes a `security.txt` file following RFC 9116, giving researchers a clear channel for reporting vulnerabilities. SaaSift discovered the new file on the following scan and, correctly, did not confuse it with the hidden-file responses it filters. The health check and the `401` behavior remain as recommendations.

## What changed in the tool

Each of the situations described here exposed a gap between how SaaSift was designed and how real infrastructure behaves, and each one was handled the same way. The behavior was reproduced in a test server before the code was changed. The calibration test imitates App A's combination of application shell, S3 errors and API redirects. The hidden-file test imitates a server that denies every dotfile. The discovery tests reproduce the nested sitemap, and the frontend tests reproduce a page whose only JavaScript is inline. The tests remain in the repository, so a future change that reintroduces one of these problems fails immediately.

The scanner also became more conservative in what it claims. Calibration discards a result only when it matches a known "not found" fingerprint, a source map is reported only when the response is a valid source map rather than a `200` from the application shell, and firewall block pages are labeled rather than interpreted. When the tool cannot know, it says what it saw.

## Reproducing the methodology

The same approach applies to any application you are authorized to test. A first scan with calibration disabled shows how the target lies:

```bash
saasift -u https://staging.example.com -rate 10 -calibrate=false -js=false -discover=false
```

A normal scan then applies calibration, discovery and frontend analysis, and `-v` shows what was filtered and why:

```bash
saasift -u https://staging.example.com -rate 10 -v
```

If the frontend reveals an API host, it can be scanned on its own:

```bash
saasift -u https://api.example.com -rate 5 -discover=false -js=false
```

And storage you own can be checked directly:

```bash
saasift -u https://example.com -bucket your-bucket -discover=false -js=false -w - < /dev/null
```

## Conclusion

Content discovery on modern applications is less a matter of sending requests than of interpreting responses. In both applications the raw results were overwhelmingly misleading, and the useful information came from understanding why a server answered the way it did: an application shell answering for every route, a storage service hiding which files exist, a firewall blocking names it recognizes. SaaSift encodes those interpretations so that the next audit starts where this one ended.