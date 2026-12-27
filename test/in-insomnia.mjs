// Runs the plugin inside the real app: opens requests one after the other, presses Send, and lets receivers judge what arrives.
// node test/in-insomnia.mjs <Insomnia program> <folder of the unpacked plugin> <folder for pictures> [sandbox | elevated | header]
// sandbox: with "Sandbox all plugin code" (13). elevated: with "Allow elevated access for plugins" (11 and 12), which the menu needs there.
// header: without that, so only requests that write the header themselves.
import { cp, mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { _electron } from 'playwright-core';

const { RECEIVERS, SECRETS } = createRequire(import.meta.url)('./receivers.js');
const [program, plugin, pictures, mode] = process.argv.slice(2);
await mkdir(pictures, { recursive: true });

/** @type {Map<string, { headers: Record<string, string>, raw: string, taken: boolean }>} */
const arrived = new Map();
const server = createServer(async (request, response) => {
	const parts = [];
	for await (const part of request) parts.push(part);
	const raw = Buffer.concat(parts).toString();
	const [, name, scheme] = request.url.split('/');
	const taken = await RECEIVERS[scheme](raw, request.headers);
	arrived.set(name, { headers: request.headers, raw, taken });
	response.writeHead(taken ? 200 : 401, { 'content-type': 'application/json' }).end(JSON.stringify({ taken }));
});
await new Promise((done) => server.listen(4599, '127.0.0.1', done));

// The requests: every way to sign, every wrong one, and the three places a secret can come from.
const JSON_BODY = { mimeType: 'application/json', text: '{\n  "type": "order.paid",\n  "note": "Grüße, 你好 🎉"\n}' };
const wishes = [];
for (const scheme of Object.keys(RECEIVERS)) wishes.push({ name: `${scheme}-right`, scheme, wish: `${scheme} ${SECRETS[scheme]}`, taken: true });
for (const problem of ['old', 'forged', 'changed', 'unsigned']) wishes.push({ name: `standard-${problem}`, scheme: 'standard', wish: `standard:${problem} ${SECRETS.standard}`, taken: false });
wishes.push({ name: 'from-environment', scheme: 'standard', wish: 'standard {{ _.webhook_secret }}', taken: true });
if (mode !== 'header') {
	wishes.push({ name: 'from-menu', scheme: 'stripe', wish: `{% signedwebhook 'stripe', '${SECRETS.stripe}', '' %}`, taken: true });
	wishes.push({ name: 'from-menu-old', scheme: 'stripe', wish: `{% signedwebhook 'stripe', '${SECRETS.stripe}', 'old' %}`, taken: false });
}
wishes.push({ name: 'form', scheme: 'slack', wish: `slack ${SECRETS.slack}`, taken: true, body: { mimeType: 'application/x-www-form-urlencoded', params: [{ name: 'text', value: "it's (100%) ~*-._! ü 你好" }, { name: 'a b', value: '1&2=3' }] } });

const now = Date.now();
const doc = (id, type, parentId, more) => JSON.stringify({ _id: id, type, parentId, created: now, modified: now, ...more });
const data = await mkdtemp(join(tmpdir(), 'insomnia-'));
await cp(plugin, join(data, 'plugins', 'insomnia-plugin-signed-webhooks'), { recursive: true });
const save = (type, lines) => writeFile(join(data, `insomnia.${type}.db`), `${lines.join('\n')}\n`);
await save('Settings', [doc('set_test', 'Settings', null, { pluginSandboxEnabled: mode === 'sandbox', pluginsAllowElevatedAccess: mode === 'elevated', enableAnalytics: false, hasPromptedAnalytics: true, updateAutomatically: false })]);
await save('Environment', [doc('env_test', 'Environment', 'wrk_scratchpad', { name: 'Base Environment', data: { webhook_secret: SECRETS.standard }, dataPropertyOrder: null })]);
await save('Request', wishes.map(({ name, scheme, wish, body = JSON_BODY }, i) => doc(`req_${name}`, 'Request', 'wrk_scratchpad', {
	name, url: `http://127.0.0.1:4599/${name}/${scheme}`, method: 'POST', body, metaSortKey: i, authentication: {}, parameters: [],
	headers: [{ name: 'Content-Type', value: body.mimeType }, { name: 'X-Sign-Webhook', value: wish }],
})));

const app = await _electron.launch({
	executablePath: program,
	args: ['--no-sandbox'],
	env: { ...process.env, INSOMNIA_DATA_PATH: data, INSOMNIA_SKIP_ONBOARDING: 'true', PLAYWRIGHT: 'true' },
	timeout: 90_000,
});
const page = await app.firstWindow({ timeout: 90_000 });
page.setDefaultTimeout(30_000);
let shot = 0;
const look = (what) => page.screenshot({ path: join(pictures, `${mode || 'plain'}-${String(++shot).padStart(2, '0')}-${what}.png`) }).catch(() => {});
let wrong = 0;
const say = (good, text) => {
	console.log(`${good ? 'ok   ' : 'WRONG'} ${text}`);
	if (!good) wrong++;
};

try {
	await page.waitForLoadState();
	await app.evaluate(({ BrowserWindow }) => BrowserWindow.getAllWindows().find((one) => one.isVisible())?.setBounds({ x: 0, y: 0, width: 1500, height: 1300 }));
	await page.getByLabel('Use local Scratch Pad').click();
	await page.evaluate(() => localStorage.setItem('plugin-system-changes-toast-shown', 'true'));
	await page.waitForTimeout(4000);
	await look('scratch-pad');
	console.log('version', await app.evaluate(({ app: self }) => self.getVersion()));
	for (const { name, scheme, taken, body } of wishes) {
		await page.getByText(name, { exact: true }).first().click();
		await page.getByText(`:4599/${name}/${scheme}`).first().waitFor(); // or Send would still belong to the request before
		if (name === wishes[0].name) await page.getByRole('button', { name: 'Got it' }).click({ timeout: 3000 }).catch(() => {});
		await page.getByRole('tab', { name: 'Headers' }).first().click();
		await page.getByRole('button', { name: 'Send', exact: true }).first().click();
		for (let i = 0; i < 100 && !arrived.has(name); i++) await page.waitForTimeout(100);
		const got = arrived.get(name);
		if (!got) {
			say(false, `${name}: nothing arrived`);
			await look(name);
			continue;
		}
		const clean = !('x-sign-webhook' in got.headers) && !JSON.stringify(got.headers).includes(SECRETS[scheme].slice(6));
		say(got.taken === taken && clean && (body || got.raw === JSON_BODY.text), `${name}: ${got.taken ? 'taken' : 'refused'}${clean ? '' : ', the secret went out'}`);
		await page.getByText(got.taken ? '200 OK' : '401 Unauthorized').first().waitFor();
		if (/right|menu|standard/.test(name)) await look(name);
	}
} catch (error) {
	say(false, String(error));
	await look('stopped');
	console.log((await page.locator('body').innerText().catch(() => '')).slice(0, 1500));
}
console.log(wrong ? `${wrong} wrong` : 'all right');
app.process().kill('SIGKILL');
process.exit(wrong ? 1 : 0);
