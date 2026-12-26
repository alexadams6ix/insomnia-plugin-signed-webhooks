'use strict';
const { SCHEMES } = require('./lib/schemes');

const HEADER = 'X-Sign-Webhook';

/** What can be wrong on purpose. A good receiver refuses all of them. */
const PROBLEMS = {
	old: 'ten minutes old, signature right',
	forged: 'signed with another secret',
	changed: 'body changed after signing',
	unsigned: 'no signature at all',
};

/**
 * Reads "standard whsec_..." or "standard:old whsec_...".
 * @param {string} wish
 */
function read(wish) {
	const [, name = '', problem = '', secret = ''] = /^\s*([^\s:]*)(?::(\S*))?\s*([\s\S]*?)\s*$/.exec(wish) || [];
	const scheme = SCHEMES[name.toLowerCase()];
	if (!scheme) throw new Error(`${HEADER}: "${name}" is not known. Write one of ${Object.keys(SCHEMES).join(', ')}, then the secret.`);
	if (problem && !PROBLEMS[problem]) throw new Error(`${HEADER}: "${problem}" is not known. After the colon write one of ${Object.keys(PROBLEMS).join(', ')}.`);
	if (!secret) throw new Error(`${HEADER}: write the secret after "${name}".`);
	if (problem === 'old' && !scheme.time && !scheme.dated) throw new Error(`${HEADER}: ${scheme.title} signs no time, so a receiver cannot tell an old delivery from a new one.`);
	return { scheme, problem, secret };
}

/** Encodes a form the way browsers and Insomnia do. */
const formPart = (text) => encodeURIComponent(text).replace(/%20/g, '+').replace(/[!'()~]/g, (sign) => `%${sign.charCodeAt(0).toString(16).toUpperCase()}`);

/** The body as it will be sent. */
function bodyText(body) {
	if (!body) return '';
	if (body.fileName || body.mimeType === 'multipart/form-data') throw new Error(`${HEADER}: a file or a multipart form cannot be signed. Use a JSON, text or form body.`);
	if (body.mimeType === 'application/x-www-form-urlencoded') return (body.params || []).filter((one) => !one.disabled).map((one) => `${formPart(one.name)}=${formPart(one.value || '')}`).join('&');
	return body.text || '';
}

/** Takes the wish out of the request and puts the headers of a real delivery in. */
function sign({ request }) {
	const wish = request.getHeader(HEADER);
	if (wish === null) return;
	request.removeHeader(HEADER);
	const { scheme, problem, secret } = read(wish);

	const own = (header) => (header && request.getHeader(header)) || '';
	const id = own(scheme.id) || (scheme.newId ? scheme.newId() : '');
	const time = (/^\d+$/.test(own(scheme.time)) ? Number(own(scheme.time)) : Math.floor(Date.now() / 1000)) - (problem === 'old' ? 600 : 0);
	if (scheme.id) request.setHeader(scheme.id, id);
	if (scheme.time) request.setHeader(scheme.time, String(time));
	if (problem === 'unsigned') return;

	const body = bodyText(request.getBody());
	const start = secret.startsWith('whsec_') ? 6 : 0;
	const other = `${secret.slice(0, start)}${secret[start] === 'A' ? 'B' : 'A'}${secret.slice(start + 1)}`;
	const headers = scheme.sign(problem === 'forged' ? other : secret, { id, time, body: problem === 'changed' ? `${body} ` : body });
	for (const [name, value] of Object.entries(headers)) request.setHeader(name, value);
}

module.exports.requestHooks = [sign];

module.exports.templateTags = [
	{
		name: 'signedwebhook',
		displayName: 'Signed webhook',
		description: `Value for the header ${HEADER}: signs this request the way a sender of webhooks does`,
		liveDisplayName: ([as, , problem]) => `Signed webhook: ${(SCHEMES[as && as.value] || {}).title || ''}${problem && problem.value ? `, ${PROBLEMS[problem.value]}` : ''}`,
		disablePreview: () => true, // the preview would show the secret
		args: [
			{ displayName: 'Sign as', type: 'enum', defaultValue: 'standard', options: Object.entries(SCHEMES).map(([value, { title }]) => ({ displayName: title, value })) },
			{ displayName: 'Secret', type: 'string', defaultValue: '', placeholder: 'whsec_...', help: 'The secret your receiver checks with. Use one for tests, best from an environment variable.' },
			{ displayName: 'Send it', type: 'enum', defaultValue: '', options: [{ displayName: 'as it should be', value: '' }, ...Object.entries(PROBLEMS).map(([value, displayName]) => ({ displayName, value }))] },
		],
		run: (_context, as, secret, problem) => `${as}${problem ? `:${problem}` : ''} ${secret}`,
	},
];
