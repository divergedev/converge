import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const scriptDir = import.meta.dirname;
const repoRoot = path.resolve(scriptDir, '..', '..');

function resolvePlaywrightModules() {
  const candidates = [
    process.env.PLAYWRIGHT_NODE_MODULES,
    path.resolve(scriptDir, '..', 'node_modules'),
    path.resolve(repoRoot, 'web', 'node_modules'),
  ].filter(Boolean);

  for (const dir of candidates) {
    try {
      const playwright = require(path.join(dir, '@playwright/test'));
      const AxeBuilder = require(path.join(dir, '@axe-core/playwright')).default;
      return { playwright, AxeBuilder };
    } catch {
      // Try next candidate directory.
    }
  }
  throw new Error(
    `Could not locate @playwright/test and @axe-core/playwright in: ${candidates.join(', ')}. Set PLAYWRIGHT_NODE_MODULES if installed elsewhere.`,
  );
}

const { playwright, AxeBuilder } = resolvePlaywrightModules();

const UI_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'";

const distDir = path.resolve(process.argv[2] || path.resolve(repoRoot, 'pkg/api/ui/dist'));
const engineName = process.argv[3] || 'chromium';

// Minimal zero-dependency protobuf wire encoder
function varint(n) {
  let v = BigInt(n);
  const out = [];
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
  return Buffer.from(out);
}
const tag = (f, w) => varint((BigInt(f) << 3n) | BigInt(w));
const fStr = (f, s) => {
  if (!s) return Buffer.alloc(0);
  const b = Buffer.from(s, 'utf8');
  return Buffer.concat([tag(f, 2), varint(b.length), b]);
};
const fBytes = (f, b) => (b && b.length ? Buffer.concat([tag(f, 2), varint(b.length), b]) : Buffer.alloc(0));
const fMsg = (f, b) => Buffer.concat([tag(f, 2), varint(b.length), b]);
const fBool = (f, v) => (v ? Buffer.concat([tag(f, 0), varint(1)]) : Buffer.alloc(0));
const fInt = (f, v) => (v ? Buffer.concat([tag(f, 0), varint(v)]) : Buffer.alloc(0));
const msg = (...parts) => Buffer.concat(parts);

// Valid 1x1 PNG
const TINY_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
  'base64',
);

const nowTs = msg(fInt(1, 1734700000));

function buildMockResponse(rpcName) {
  const caps = msg(
    fBool(1, true),
    fBool(2, true),
    fBool(3, true),
    fBool(4, true),
    fBool(5, true),
    fBool(6, true),
    fBool(7, true),
    fBool(8, true),
    fBool(9, true),
    fBool(10, true),
    fBool(11, true),
    fBool(12, true),
    fBool(13, true),
    fBool(14, true),
    fBool(16, true),
    fBool(24, true),
  );
  const runSummary = msg(
    fStr(1, 'wf-demo-1'),
    fStr(2, 'run-demo-1'),
    fStr(3, 'task'),
    fStr(4, 'github.com/org/api'),
    fStr(5, 'WAITING_APPROVAL'),
    fStr(6, 'human_review'),
    fInt(7, 1),
    fInt(8, 3),
    fInt(9, 1),
    fStr(10, 'tier_1'),
    fStr(11, '42'),
    fStr(12, 'https://vcs.example.com/org/api/pulls/42'),
    fStr(13, 'deadbeef1234'),
    fStr(14, 'https://preview.example.com/run-demo-1'),
    fStr(15, 'platform'),
    fStr(16, 'tenant-a'),
    fStr(17, 'dev'),
    fStr(18, 'us'),
    fStr(20, 'mis-demo-1'),
    fStr(22, 'abcdef0123456789'),
    fInt(23, 12),
    fInt(24, 500),
    fMsg(27, nowTs),
    fMsg(28, nowTs),
  );
  const missionSummary = msg(
    fStr(1, 'mis-demo-1'),
    fStr(2, 'us'),
    fStr(3, 'platform'),
    fInt(7, 1),
    fInt(8, 4),
    fInt(9, 2),
    fInt(10, 2),
    fStr(11, 'Unify Mobile & Web Studio'),
    fStr(12, 'github.com/org/api'),
    fInt(14, 1),
    fStr(15, 'sha256spec0123456789'),
    fStr(16, 'wf-demo-1'),
    fMsg(22, nowTs),
    fMsg(23, nowTs),
  );

  switch (rpcName) {
    case 'GetCallerIdentity': {
      const cellUS = msg(fStr(1, 'us'), fStr(2, 'US (dev)'), fStr(3, 'https://us.example.com'), fBool(4, true));
      const cellEU = msg(fStr(1, 'eu'), fStr(2, 'EU (dev)'), fStr(3, 'https://eu.example.com'), fBool(4, false));
      const ident = msg(
        fStr(1, 'user-1'),
        fStr(2, 'dev@example.com'),
        fStr(3, 'Dev Operator'),
        fInt(4, 1),
        fInt(5, 1),
        fStr(11, 'us'),
        fMsg(14, caps),
        fStr(15, 'US (dev)'),
        fMsg(16, cellUS),
        fMsg(16, cellEU),
      );
      return msg(fMsg(1, ident));
    }
    case 'ListActionInbox': {
      const item = msg(fMsg(1, runSummary), fStr(2, 'approve_merge'), fStr(3, 'human'), fMsg(6, nowTs));
      return msg(fMsg(1, item));
    }
    case 'ListMissions':
      return msg(fMsg(1, missionSummary), fInt(3, 1));
    case 'ListTemplates': {
      const tpl = msg(
        fStr(1, 'tpl-1'),
        fStr(2, 'Security Patch'),
        fStr(3, 'Standard CVE fix mission'),
        fInt(4, 1),
        fInt(5, 2),
        fStr(6, 'Patch CVE in target repo'),
        fStr(7, 'github.com/org/api'),
      );
      return msg(fMsg(1, tpl));
    }
    case 'GetMissionDetail': {
      const mMsg = msg(
        fStr(1, 'm-1'),
        fStr(2, 'mis-demo-1'),
        fInt(3, 1),
        fStr(4, 'planner'),
        fStr(5, 'converge'),
        fStr(6, 'Ready for plan review with full parity checks.'),
        fMsg(8, nowTs),
      );
      const specDraft = msg(
        fStr(1, 'Deliver universal mobile + web UI'),
        fStr(4, 'github.com/org/api'),
        fStr(5, 'sha256spec0123456789'),
      );
      const step = msg(
        fStr(1, 'step-1'),
        fStr(2, 'github.com/org/api'),
        fStr(4, 'test'),
        fStr(6, 'Build and verify app'),
      );
      const plan = msg(fInt(1, 2), fBool(2, true), fMsg(3, step));
      const specVer = msg(
        fStr(1, 'mis-demo-1'),
        fInt(2, 1),
        fStr(3, 'sha256spec0123456789'),
        fMsg(4, specDraft),
        fMsg(5, plan),
      );
      const detail = msg(
        fMsg(1, missionSummary),
        fMsg(3, specVer),
        fMsg(4, mMsg),
        fMsg(6, runSummary),
      );
      return msg(fMsg(1, detail));
    }
    case 'ListRuns':
      return msg(fMsg(1, runSummary), fInt(3, 1));
    case 'GetRunDetail': {
      const gate1 = msg(fStr(1, 'ci_green'), fBool(2, true), fStr(3, 'passed'), fStr(4, 'All jobs passed'), fBool(5, true));
      const gate2 = msg(fStr(1, 'dlp_clean'), fBool(2, true), fStr(3, 'passed'), fStr(4, '0 findings'), fBool(5, true));
      const gate3 = msg(fStr(1, 'review_approved'), fBool(2, false), fStr(3, 'pending'), fStr(4, 'Awaiting human'), fBool(5, true));
      const ev = msg(fInt(1, 1), fStr(2, 'wf-demo-1'), fStr(3, 'STEP_STARTED'), fStr(4, '{"step":"verify"}'), fMsg(5, nowTs));
      const detail = msg(
        fMsg(1, runSummary),
        fStr(2, 'verify'),
        fStr(3, 'ok'),
        fMsg(4, gate1),
        fMsg(4, gate2),
        fMsg(4, gate3),
        fMsg(7, ev),
      );
      return msg(fMsg(1, detail));
    }
    case 'GetRunDiff': {
      const f = msg(
        fStr(1, 'pkg/api/server.go'),
        fStr(2, 'modified'),
        fInt(3, 2),
        fInt(4, 1),
        fStr(5, '@@ -1,2 +1,3 @@\n-oldLine()\n+newLine()\n+extraLine()'),
      );
      const diff = msg(
        fStr(1, 'wf-demo-1'),
        fStr(2, 'github.com/org/api'),
        fStr(3, 'base111'),
        fStr(4, 'deadbeef1234'),
        fStr(5, '42'),
        fMsg(6, f),
        fInt(8, 1),
      );
      return msg(fMsg(1, diff));
    }
    case 'CommentOnChange':
      return msg(fStr(1, 'cmt-1'), fBool(2, true), fStr(4, 'Comment posted to VCS.'));
    case 'GetRunArtifact': {
      const art = msg(
        fStr(1, 'wf-demo-1'),
        fStr(2, 'preview-shot'),
        fStr(3, 'preview.png'),
        fStr(4, 'image/png'),
        fBytes(5, TINY_PNG),
        fStr(6, 'sha256png'),
        fInt(7, TINY_PNG.length),
      );
      return msg(fMsg(1, art));
    }
    case 'GetControlFlags':
      return Buffer.alloc(0);
    case 'GetFactorySummary':
      return msg(fMsg(1, msg(fInt(1, 1), fInt(4, 1), fInt(7, 1))));
    case 'ListConnectedOAuth': {
      const acct = msg(
        fStr(1, 'gitlab'),
        fStr(2, 'us'),
        fStr(3, 'read_api'),
        fMsg(4, nowTs),
        fBool(6, true),
        fStr(7, 'refreshable'),
      );
      const availGitlab = msg(
        fStr(1, 'gitlab'),
        fStr(2, 'GitLab'),
        fStr(3, 'vcs'),
        fStr(4, 'read_api'),
        fBool(5, true),
        fStr(6, 'refreshable'),
      );
      const availFigma = msg(
        fStr(1, 'figma'),
        fStr(2, 'Figma'),
        fStr(3, 'design'),
        fStr(4, 'file_read'),
        fBool(5, false),
        fStr(6, 'not_connected'),
      );
      return msg(fStr(1, 'us'), fMsg(2, acct), fMsg(3, availGitlab), fMsg(3, availFigma));
    }
    case 'VerifyAuditChain':
      return msg(fBool(1, true), fInt(2, 42), fStr(4, 'v2'), fStr(5, 'hash999'));
    case 'ExplainAuthz':
      return msg(fBool(1, true), fStr(2, 'ALLOW'), fStr(3, 'Role permits action'));
    default:
      return Buffer.alloc(0);
  }
}

function contentType(filePath) {
  switch (path.extname(filePath).toLowerCase()) {
    case '.html':
      return 'text/html; charset=utf-8';
    case '.js':
    case '.mjs':
      return 'text/javascript; charset=utf-8';
    case '.css':
      return 'text/css; charset=utf-8';
    case '.json':
      return 'application/json; charset=utf-8';
    case '.webmanifest':
      return 'application/manifest+json; charset=utf-8';
    case '.svg':
      return 'image/svg+xml';
    case '.png':
      return 'image/png';
    default:
      return 'application/octet-stream';
  }
}

function findCachedBinary(prefix, relativeCandidates) {
  const cacheDirs = [
    process.env.PLAYWRIGHT_BROWSERS_PATH,
    path.join(os.homedir(), 'Library/Caches/ms-playwright'),
    path.join(os.homedir(), '.cache/ms-playwright'),
  ].filter(Boolean);

  for (const cacheDir of cacheDirs) {
    if (!fs.existsSync(cacheDir)) continue;
    const dirs = fs.readdirSync(cacheDir).filter((d) => d.startsWith(prefix)).sort().reverse();
    for (const d of dirs) {
      for (const rel of relativeCandidates) {
        const candidate = path.join(cacheDir, d, rel);
        if (fs.existsSync(candidate)) {
          return candidate;
        }
      }
    }
  }
  return undefined;
}

async function launchBrowser(engine) {
  if (engine === 'webkit') {
    const exe =
      process.env.PLAYWRIGHT_WEBKIT_EXECUTABLE_PATH ||
      findCachedBinary('webkit-', ['pw_run.sh']);
    try {
      return await playwright.webkit.launch({ headless: true });
    } catch {
      return await playwright.webkit.launch(exe ? { headless: true, executablePath: exe } : { headless: true });
    }
  }
  const exe =
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ||
    findCachedBinary('chromium_headless_shell-', [
      'chrome-headless-shell-mac-arm64/chrome-headless-shell',
      'chrome-headless-shell-mac-x64/chrome-headless-shell',
      'chrome-linux/headless_shell',
    ]);
  try {
    return await playwright.chromium.launch({ headless: true });
  } catch {
    return await playwright.chromium.launch(exe ? { headless: true, executablePath: exe } : { headless: true });
  }
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', 'http://127.0.0.1');
  if (url.pathname === '/auth/config') {
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(
      JSON.stringify({
        issuer: 'https://id.example.com',
        mobileClientId: 'converge-mobile',
        apiBaseUrl: 'https://api.example.com',
        cellRegion: 'us',
        displayName: 'US (dev)',
      }),
    );
    return;
  }
  if (url.pathname.startsWith('/converge.v1.ConvergeService/')) {
    const rpcName = url.pathname.slice('/converge.v1.ConvergeService/'.length);
    const isStream = rpcName === 'WatchRunEvents' || rpcName === 'WatchMission';
    req.resume();
    req.on('end', () => {
      if (isStream) {
        const endJson = Buffer.from('{}', 'utf8');
        const frame = Buffer.alloc(5 + endJson.length);
        frame[0] = 0x02;
        frame.writeUInt32BE(endJson.length, 1);
        endJson.copy(frame, 5);
        res.writeHead(200, {
          'Content-Type': 'application/connect+proto',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(frame);
        return;
      }
      const body = buildMockResponse(rpcName);
      res.writeHead(200, {
        'Content-Type': 'application/proto',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(body);
    });
    return;
  }
  if (url.pathname === '/ui' || url.pathname === '/') {
    res.writeHead(307, { Location: '/ui/' });
    res.end();
    return;
  }
  if (!url.pathname.startsWith('/ui/')) {
    res.writeHead(404);
    res.end();
    return;
  }
  let rel = url.pathname.slice('/ui/'.length);
  if (
    rel === '' ||
    rel === 'inbox' ||
    rel === 'missions' ||
    rel === 'floor' ||
    rel === 'catalog' ||
    rel === 'ops' ||
    rel === 'pair' ||
    /^missions\/[^/.]+$/.test(rel) ||
    /^runs\/[^/.]+$/.test(rel)
  ) {
    rel = 'index.html';
  }
  const safePath = path.join(distDir, rel);
  if (!safePath.startsWith(distDir) || !fs.existsSync(safePath) || fs.statSync(safePath).isDirectory()) {
    res.writeHead(404);
    res.end();
    return;
  }
  res.writeHead(200, {
    'Content-Type': contentType(safePath),
    'Content-Security-Policy': UI_CSP,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cache-Control': rel === 'index.html' ? 'no-store' : 'public, max-age=300',
  });
  res.end(fs.readFileSync(safePath));
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port } = server.address();
const baseUrl = `http://127.0.0.1:${port}/ui/`;

let browser;
const report = {
  engine: engineName,
  distDir,
  checks: {},
  cspViolations: [],
  consoleErrors: [],
  pageErrors: [],
  failedRequests: [],
  storage: null,
  axe: {},
};

async function runAxe(page, label) {
  const res = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  report.axe[label] = res.violations.map((v) => ({
    id: v.id,
    impact: v.impact,
    help: v.help,
    nodes: v.nodes.map((n) => n.target.join(' ')).slice(0, 3),
  }));
}

try {
  browser = await launchBrowser(engineName);

  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await context.newPage();

  await page.addInitScript(() => {
    window.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      window.__cspViolations.push({
        violatedDirective: e.violatedDirective,
        effectiveDirective: e.effectiveDirective,
        blockedURI: e.blockedURI,
        sourceFile: e.sourceFile,
        lineNumber: e.lineNumber,
      });
    });
  });

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      report.consoleErrors.push(msg.text());
    }
  });
  page.on('pageerror', (err) => {
    report.pageErrors.push(err.message);
  });
  page.on('response', (res) => {
    if (res.status() >= 400) {
      report.failedRequests.push({ url: res.url(), status: res.status() });
    }
  });

  const collectCsp = async () => {
    const cur = await page.evaluate(() => window.__cspViolations || []);
    report.cspViolations.push(...cur);
  };

  // 1. Inbox + CellSwitcher + QrPairModal
  await page.goto(baseUrl, { waitUntil: 'networkidle' });
  await page.waitForTimeout(700);
  report.checks.inboxLoaded = (await page.textContent('body')).includes('Action Inbox');
  await runAxe(page, 'desktop-inbox');

  await page.getByLabel('Region: US (dev). Switch cell.').click();
  await page.waitForTimeout(200);
  report.checks.cellSwitcherMenu = (await page.textContent('body')).includes('EU (dev)');
  await page.keyboard.press('Escape');

  await page.getByRole('button', { name: 'Connect Phone' }).click();
  await page.waitForTimeout(400);
  report.checks.qrSvgRendered = (await page.locator('svg[aria-label="Cell pairing QR code"]').count()) === 1;
  report.checks.qrNoInlineStyle = await page.evaluate(() => {
    const svg = document.querySelector('svg[aria-label="Cell pairing QR code"]');
    return Boolean(svg && !svg.hasAttribute('style') && !svg.querySelector('[style]'));
  });
  await runAxe(page, 'desktop-qr-modal');
  await page.getByRole('button', { name: 'Close Connect Phone dialog' }).click();

  // 2. Missions + Templates
  await page.getByRole('tab', { name: 'Missions' }).click();
  await page.waitForTimeout(400);
  report.checks.missionsAndTemplates = (await page.textContent('body')).includes('Security Patch');
  await runAxe(page, 'desktop-missions');

  // 3. Mission Workspace (all 4 tabs)
  await page.getByRole('button', { name: /Unify Mobile & Web Studio/ }).click();
  await page.waitForTimeout(400);
  const workspaceTabs = [
    { name: 'Spec Chat', marker: 'Conversation' },
    { name: 'Sources', marker: 'Attach External Context Source' },
    { name: 'Plan & Flight Check', marker: 'Revise Plan' },
    { name: 'Review & Steering', marker: 'Anchored Review Threads' },
  ];
  let allTabsVerified = true;
  const workspaceTabDetails = {};
  for (const { name, marker } of workspaceTabs) {
    const tab = page.getByRole('tab', { name });
    await tab.click();
    await page.waitForTimeout(200);
    const ariaSelected = await tab.getAttribute('aria-selected');
    const bodyText = await page.textContent('body');
    const hasMarker = Boolean(bodyText?.includes(marker));
    workspaceTabDetails[name] = { ariaSelected, hasMarker };
    if (ariaSelected !== 'true' || !hasMarker) {
      allTabsVerified = false;
    }
  }
  report.checks.missionWorkspace4Tabs = allTabsVerified;
  if (!allTabsVerified) {
    report.workspaceTabDetails = workspaceTabDetails;
  }
  await runAxe(page, 'desktop-mission-workspace');

  // 3b. Floor & Catalog tabs
  await collectCsp();
  await page.goto(`${baseUrl}floor`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(400);
  await runAxe(page, 'desktop-floor');
  await page.getByRole('tab', { name: 'Catalog' }).click();
  await page.waitForTimeout(300);
  await runAxe(page, 'desktop-catalog');

  // 4. Run Workbench (all 5 tabs + comment + artifact PNG)
  await collectCsp();
  await page.goto(`${baseUrl}runs/wf-demo-1`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(600);
  report.checks.diffViewerRendered = (await page.textContent('body')).includes('pkg/api/server.go');
  await page.getByText('Comment on file').click();
  await page.waitForTimeout(150);
  await page.getByLabel('Review comment for pkg/api/server.go').fill('LGTM!');
  await page.getByText('Post comment').click();
  await page.waitForTimeout(300);
  report.checks.diffCommentPosted = (await page.textContent('body')).includes('Comment posted to VCS.');

  await page.getByRole('tab', { name: 'Fence Matrix' }).click();
  await page.waitForTimeout(200);
  report.checks.fenceMatrixRendered = (await page.textContent('body')).includes('residency_pinned');

  await page.getByRole('tab', { name: 'Proofs & WORM' }).click();
  await page.waitForTimeout(200);
  await page.getByRole('tab', { name: 'Live Events' }).click();
  await page.waitForTimeout(200);
  await page.getByRole('tab', { name: 'Artifacts' }).click();
  await page.waitForTimeout(200);
  await page.getByRole('button', { name: 'Load Artifact' }).click();
  await page.waitForTimeout(400);
  report.checks.visualComparatorRendered = (await page.textContent('body')).includes('Visual Comparator');
  await runAxe(page, 'desktop-run-workbench');

  // 5. Ops (Kill switches, Submit Work Order, Connected OAuth)
  await collectCsp();
  await page.goto(`${baseUrl}ops`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(500);
  const opsText = await page.textContent('body');
  report.checks.opsParity =
    opsText.includes('Operations & Audit') &&
    opsText.includes('Submit Work Order') &&
    opsText.includes('Connected OAuth Accounts') &&
    opsText.includes('gitlab') &&
    opsText.includes('Connected (auto-refresh)') &&
    opsText.includes('Connect Figma');
  await runAxe(page, 'desktop-ops');

  // 6. Mobile viewport check on Ops & Inbox
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(300);
  await runAxe(page, 'mobile-ops');

  await collectCsp();
  await page.goto(`${baseUrl}inbox`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(400);
  await runAxe(page, 'mobile-inbox');

  await collectCsp();
  report.storage = await page.evaluate(async () => {
    const idb = typeof indexedDB?.databases === 'function' ? await indexedDB.databases() : [];
    return {
      local: window.localStorage.length,
      session: window.sessionStorage.length,
      indexedDbCount: idb.length,
    };
  });

  console.log(JSON.stringify(report, null, 2));
} finally {
  if (browser) await browser.close();
  server.close();
}

const axeEmpty = Object.values(report.axe).every((arr) => arr.length === 0);
const checksOk = Object.values(report.checks).every(Boolean);
const ok =
  report.cspViolations.length === 0 &&
  report.consoleErrors.length === 0 &&
  report.pageErrors.length === 0 &&
  report.failedRequests.length === 0 &&
  report.storage?.local === 0 &&
  report.storage?.session === 0 &&
  report.storage?.indexedDbCount === 0 &&
  checksOk &&
  axeEmpty;

if (!ok) {
  process.exit(1);
}
