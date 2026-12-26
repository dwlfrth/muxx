// Javascript is generated from typescript, do not modify generated javascript because changes will be overwritten.

export {dom, style, attr, prop, ElemArg, productName, productTitle, productTitled, productVersion, productHeaders, oidcCSRFTokenTake, loginForm, popup, popupStyled, localStorageGet, localStorageRemove, check, errmsg, prewrap, crumblink, Crumb, pageHeader, pageFooter, domainName, domainString, box, formatQuotaSize, parseDuration, formatDuration, randomPassword, routePages}

type ElemArg = string | String | Element | Function | {_class: string[]} | {_attrs: {[k: string]: string}} | {_styles: {[k: string]: string | number}} | {_props: {[k: string]: any}} | {root: HTMLElement} | ElemArg[]

// Start of unicode block (rough approximation of script), from https://www.unicode.org/Public/UNIDATA/Blocks.txt
const scriptblocks = [0x0000, 0x0080, 0x0100, 0x0180, 0x0250, 0x02B0, 0x0300, 0x0370, 0x0400, 0x0500, 0x0530, 0x0590, 0x0600, 0x0700, 0x0750, 0x0780, 0x07C0, 0x0800, 0x0840, 0x0860, 0x0870, 0x08A0, 0x0900, 0x0980, 0x0A00, 0x0A80, 0x0B00, 0x0B80, 0x0C00, 0x0C80, 0x0D00, 0x0D80, 0x0E00, 0x0E80, 0x0F00, 0x1000, 0x10A0, 0x1100, 0x1200, 0x1380, 0x13A0, 0x1400, 0x1680, 0x16A0, 0x1700, 0x1720, 0x1740, 0x1760, 0x1780, 0x1800, 0x18B0, 0x1900, 0x1950, 0x1980, 0x19E0, 0x1A00, 0x1A20, 0x1AB0, 0x1B00, 0x1B80, 0x1BC0, 0x1C00, 0x1C50, 0x1C80, 0x1C90, 0x1CC0, 0x1CD0, 0x1D00, 0x1D80, 0x1DC0, 0x1E00, 0x1F00, 0x2000, 0x2070, 0x20A0, 0x20D0, 0x2100, 0x2150, 0x2190, 0x2200, 0x2300, 0x2400, 0x2440, 0x2460, 0x2500, 0x2580, 0x25A0, 0x2600, 0x2700, 0x27C0, 0x27F0, 0x2800, 0x2900, 0x2980, 0x2A00, 0x2B00, 0x2C00, 0x2C60, 0x2C80, 0x2D00, 0x2D30, 0x2D80, 0x2DE0, 0x2E00, 0x2E80, 0x2F00, 0x2FF0, 0x3000, 0x3040, 0x30A0, 0x3100, 0x3130, 0x3190, 0x31A0, 0x31C0, 0x31F0, 0x3200, 0x3300, 0x3400, 0x4DC0, 0x4E00, 0xA000, 0xA490, 0xA4D0, 0xA500, 0xA640, 0xA6A0, 0xA700, 0xA720, 0xA800, 0xA830, 0xA840, 0xA880, 0xA8E0, 0xA900, 0xA930, 0xA960, 0xA980, 0xA9E0, 0xAA00, 0xAA60, 0xAA80, 0xAAE0, 0xAB00, 0xAB30, 0xAB70, 0xABC0, 0xAC00, 0xD7B0, 0xD800, 0xDB80, 0xDC00, 0xE000, 0xF900, 0xFB00, 0xFB50, 0xFE00, 0xFE10, 0xFE20, 0xFE30, 0xFE50, 0xFE70, 0xFF00, 0xFFF0, 0x10000, 0x10080, 0x10100, 0x10140, 0x10190, 0x101D0, 0x10280, 0x102A0, 0x102E0, 0x10300, 0x10330, 0x10350, 0x10380, 0x103A0, 0x10400, 0x10450, 0x10480, 0x104B0, 0x10500, 0x10530, 0x10570, 0x10600, 0x10780, 0x10800, 0x10840, 0x10860, 0x10880, 0x108E0, 0x10900, 0x10920, 0x10980, 0x109A0, 0x10A00, 0x10A60, 0x10A80, 0x10AC0, 0x10B00, 0x10B40, 0x10B60, 0x10B80, 0x10C00, 0x10C80, 0x10D00, 0x10E60, 0x10E80, 0x10EC0, 0x10F00, 0x10F30, 0x10F70, 0x10FB0, 0x10FE0, 0x11000, 0x11080, 0x110D0, 0x11100, 0x11150, 0x11180, 0x111E0, 0x11200, 0x11280, 0x112B0, 0x11300, 0x11400, 0x11480, 0x11580, 0x11600, 0x11660, 0x11680, 0x11700, 0x11800, 0x118A0, 0x11900, 0x119A0, 0x11A00, 0x11A50, 0x11AB0, 0x11AC0, 0x11B00, 0x11C00, 0x11C70, 0x11D00, 0x11D60, 0x11EE0, 0x11F00, 0x11FB0, 0x11FC0, 0x12000, 0x12400, 0x12480, 0x12F90, 0x13000, 0x13430, 0x14400, 0x16800, 0x16A40, 0x16A70, 0x16AD0, 0x16B00, 0x16E40, 0x16F00, 0x16FE0, 0x17000, 0x18800, 0x18B00, 0x18D00, 0x1AFF0, 0x1B000, 0x1B100, 0x1B130, 0x1B170, 0x1BC00, 0x1BCA0, 0x1CF00, 0x1D000, 0x1D100, 0x1D200, 0x1D2C0, 0x1D2E0, 0x1D300, 0x1D360, 0x1D400, 0x1D800, 0x1DF00, 0x1E000, 0x1E030, 0x1E100, 0x1E290, 0x1E2C0, 0x1E4D0, 0x1E7E0, 0x1E800, 0x1E900, 0x1EC70, 0x1ED00, 0x1EE00, 0x1F000, 0x1F030, 0x1F0A0, 0x1F100, 0x1F200, 0x1F300, 0x1F600, 0x1F650, 0x1F680, 0x1F700, 0x1F780, 0x1F800, 0x1F900, 0x1FA00, 0x1FA70, 0x1FB00, 0x20000, 0x2A700, 0x2B740, 0x2B820, 0x2CEB0, 0x2F800, 0x30000, 0x31350, 0xE0000, 0xE0100, 0xF0000, 0x100000]

// Find block code belongs in.
const findBlock = (code: number): number => {
	let s = 0
	let e = scriptblocks.length
	while (s < e-1) {
		let i = Math.floor((s+e)/2)
		if (code < scriptblocks[i]) {
			e = i
		} else {
			s = i
		}
	}
	return s
}

// formatText adds s to element e, in a way that makes switching unicode scripts
// clear, with alternating DOM TextNode and span elements with a "switchscript"
// class. Useful for highlighting look alikes, e.g. a (ascii 0x61) and а (cyrillic
// 0x430).
//
// This is only called one string at a time, so the UI can still display strings
// without highlighting switching scripts, by calling formatText on the parts.
const formatText = (e: HTMLElement, s: string): void => {
	// Handle some common cases quickly.
	if (!s) {
		return
	}
	// Bidi overrides, embeddings and isolates reorder the text around them, e.g.
	// "invoice\u202efdp.exe" is shown as "invoiceexe.pdf". They are shown as a visible
	// character instead. The marks (\u200e, \u200f, \u061c) that right-to-left text
	// needs cannot reverse latin text, and are kept.
	s = s.replace(/[\u202a-\u202e\u2066-\u2069]/g, '\ufffd')
	let ascii = true
	for (const c of s) {
		const cp = c.codePointAt(0) // For typescript, to check for undefined.
		if (cp !== undefined && cp >= 0x0080) {
			ascii = false
			break
		}
	}
	if (ascii) {
		e.appendChild(document.createTextNode(s))
		return
	}

	// todo: handle grapheme clusters? wait for Intl.Segmenter?

	let n = 0 // Number of text/span parts added.
	let str = '' // Collected so far.
	let block = -1 // Previous block/script.
	let mod = 1
	const put = (nextblock: number) => {
		if (n === 0 && nextblock === 0) {
			// Start was non-ascii, second block is ascii, we'll start marked as switched.
			mod = 0
		}
		if (n % 2 === mod) {
			const x = document.createElement('span')
			x.classList.add('scriptswitch')
			x.appendChild(document.createTextNode(str))
			e.appendChild(x)
		} else {
			e.appendChild(document.createTextNode(str))
		}
		n++
		str = ''
	}
	for (const c of s) {
		// Basic whitespace does not switch blocks. Will probably need to extend with more
		// punctuation in the future. Possibly for digits too. But perhaps not in all
		// scripts.
		if (c === ' ' || c === '\t' || c === '\r' || c === '\n') {
			str += c
			continue
		}
		const code: number = c.codePointAt(0) as number
		if (block < 0 || !(code >= scriptblocks[block] && (code < scriptblocks[block+1] || block === scriptblocks.length-1))) {
			const nextblock = code < 0x0080 ? 0 : findBlock(code)
			if (block >= 0) {
				put(nextblock)
			}
			block = nextblock
		}
		str += c
	}
	put(-1)
}

const _domKids = <T extends HTMLElement>(e: T, l: ElemArg[]): T => {
	l.forEach((c) => {
		const xc = c as {[k: string]: any}
		if (typeof c === 'string') {
			formatText(e, c)
		} else if (c instanceof String) {
			// String is an escape-hatch for text that should not be formatted with
			// unicode-block-change-highlighting, e.g. for textarea values.
			e.appendChild(document.createTextNode(''+c))
		} else if (c instanceof Element) {
			e.appendChild(c)
		} else if (c instanceof Function) {
			if (!c.name) {
				throw new Error('function without name')
			}
			e.addEventListener(c.name as string, c as EventListener)
		} else if (Array.isArray(xc)) {
			_domKids(e, c as ElemArg[])
		} else if (xc._class) {
			for (const s of xc._class) {
				e.classList.toggle(s, true)
			}
		} else if (xc._attrs) {
			for (const k in xc._attrs) {
				e.setAttribute(k, xc._attrs[k])
			}
		} else if (xc._styles) {
			for (const k in xc._styles) {
				const estyle: {[k: string]: any} = e.style
				estyle[k as string] = xc._styles[k]
			}
		} else if (xc._props) {
			for (const k in xc._props) {
				const eprops: {[k: string]: any} = e
				eprops[k] = xc._props[k]
			}
		} else if (xc.root) {
			e.appendChild(xc.root)
		} else {
			console.log('bad kid', c)
			throw new Error('bad kid')
		}
	})
	return e
}
const dom = {
	_kids: function(e: HTMLElement, ...kl: ElemArg[]) {
		while(e.firstChild) {
			e.removeChild(e.firstChild)
		}
		_domKids(e, kl)
	},
	_attrs: (x: {[k: string]: string}) => { return {_attrs: x}},
	_class: (...x: string[]) => { return {_class: x}},
	// The createElement calls are spelled out so typescript can derive function
	// signatures with a specific HTML*Element return type.
	div: (...l: ElemArg[]) => _domKids(document.createElement('div'), l),
	span: (...l: ElemArg[]) => _domKids(document.createElement('span'), l),
	a: (...l: ElemArg[]) => _domKids(document.createElement('a'), l),
	input: (...l: ElemArg[]) => _domKids(document.createElement('input'), l),
	textarea: (...l: ElemArg[]) => _domKids(document.createElement('textarea'), l),
	select: (...l: ElemArg[]) => _domKids(document.createElement('select'), l),
	option: (...l: ElemArg[]) => _domKids(document.createElement('option'), l),
	clickbutton: (...l: ElemArg[]) => _domKids(document.createElement('button'), [attr.type('button'), ...l]),
	submitbutton: (...l: ElemArg[]) => _domKids(document.createElement('button'), [attr.type('submit'), ...l]),
	form: (...l: ElemArg[]) => _domKids(document.createElement('form'), l),
	fieldset: (...l: ElemArg[]) => _domKids(document.createElement('fieldset'), l),
	table: (...l: ElemArg[]) => _domKids(document.createElement('table'), l),
	thead: (...l: ElemArg[]) => _domKids(document.createElement('thead'), l),
	tbody: (...l: ElemArg[]) => _domKids(document.createElement('tbody'), l),
	tfoot: (...l: ElemArg[]) => _domKids(document.createElement('tfoot'), l),
	tr: (...l: ElemArg[]) => _domKids(document.createElement('tr'), l),
	td: (...l: ElemArg[]) => _domKids(document.createElement('td'), l),
	th: (...l: ElemArg[]) => _domKids(document.createElement('th'), l),
	datalist: (...l: ElemArg[]) => _domKids(document.createElement('datalist'), l),
	h1: (...l: ElemArg[]) => _domKids(document.createElement('h1'), l),
	h2: (...l: ElemArg[]) => _domKids(document.createElement('h2'), l),
	h3: (...l: ElemArg[]) => _domKids(document.createElement('h3'), l),
	br: (...l: ElemArg[]) => _domKids(document.createElement('br'), l),
	hr: (...l: ElemArg[]) => _domKids(document.createElement('hr'), l),
	pre: (...l: ElemArg[]) => _domKids(document.createElement('pre'), l),
	label: (...l: ElemArg[]) => _domKids(document.createElement('label'), l),
	ul: (...l: ElemArg[]) => _domKids(document.createElement('ul'), l),
	li: (...l: ElemArg[]) => _domKids(document.createElement('li'), l),
	iframe: (...l: ElemArg[]) => _domKids(document.createElement('iframe'), l),
	b: (...l: ElemArg[]) => _domKids(document.createElement('b'), l),
	img: (...l: ElemArg[]) => _domKids(document.createElement('img'), l),
	style: (...l: ElemArg[]) => _domKids(document.createElement('style'), l),
	search: (...l: ElemArg[]) => _domKids(document.createElement('search'), l),
	p: (...l: ElemArg[]) => _domKids(document.createElement('p'), l),
	canvas: (...l: ElemArg[]) => _domKids(document.createElement('canvas'), l),
}
const _attr = (k: string, v: string) => { const o: {[key: string]: string} = {}; o[k] = v; return {_attrs: o} }
const attr = {
	title: (s: string) => _attr('title', s),
	value: (s: string) => _attr('value', s),
	type: (s: string) => _attr('type', s),
	tabindex: (s: string) => _attr('tabindex', s),
	src: (s: string) => _attr('src', s),
	placeholder: (s: string) => _attr('placeholder', s),
	href: (s: string) => _attr('href', s),
	checked: (s: string) => _attr('checked', s),
	selected: (s: string) => _attr('selected', s),
	id: (s: string) => _attr('id', s),
	datalist: (s: string) => _attr('datalist', s),
	rows: (s: string) => _attr('rows', s),
	target: (s: string) => _attr('target', s),
	rel: (s: string) => _attr('rel', s),
	required: (s: string) => _attr('required', s),
	multiple: (s: string) => _attr('multiple', s),
	download: (s: string) => _attr('download', s),
	disabled: (s: string) => _attr('disabled', s),
	draggable: (s: string) => _attr('draggable', s),
	rowspan: (s: string) => _attr('rowspan', s),
	colspan: (s: string) => _attr('colspan', s),
	for: (s: string) => _attr('for', s),
	role: (s: string) => _attr('role', s),
	arialabel: (s: string) => _attr('aria-label', s),
	arialive: (s: string) => _attr('aria-live', s),
	name: (s: string) => _attr('name', s),
	min: (s: string) => _attr('min', s),
	max: (s: string) => _attr('max', s),
	action: (s: string) => _attr('action', s),
	method: (s: string) => _attr('method', s),
	autocomplete: (s: string) => _attr('autocomplete', s),
	list: (s: string) => _attr('list', s),
	form: (s: string) => _attr('form', s),
	size: (s: string) => _attr('size', s),
}
const style = (x: {[k: string]: string | number}) => { return {_styles: x}}
const prop = (x: {[k: string]: any}) => { return {_props: x}}

// For builds as a distribution of mox, the version starts with the product name,
// e.g. "muxx 202611191730 (v0.0.18-...)". Versions of plain mox don't contain
// " (". The format comes from withDistribution in moxvar/distribution.go,
// whose tests pin it.
const productName = (version: string): string => {
	if (!version || version.indexOf(' (') < 0) {
		return 'mox'
	}
	return version.substring(0, version.indexOf(' '))
}

// The product name with its first letter in upper case, e.g. "Mox".
const productTitle = (version: string): string => {
	const name = productName(version)
	return name.charAt(0).toUpperCase() + name.substring(1)
}

// Returns title with a leading "Mox " replaced by the product title.
const productTitled = (title: string, version: string): string =>
	title.startsWith('Mox ') ? productTitle(version) + title.substring(3) : title

// Returns text with header names starting with "X-Mox-" using the product title
// instead, e.g. "X-Muxx-Webhook-ID", as the server sends them. Only for fixed text,
// not for values entered by users.
const productHeaders = (text: string, version: string): string =>
	text.split('X-Mox-').join('X-' + productTitle(version) + '-')

// The version without the leading product name, for use after "<product>/".
const productVersion = (version: string): string => {
	const name = productName(version)
	return name === 'mox' ? version : version.substring(name.length + 1)
}

// oidcCodeStep returns whether the page was opened to complete a login through
// single sign-on with the account's own two-factor authentication code: the
// server then redirects to "#oidc2fa". If so, it shows only the code field of the
// login form; Login is then called without username and password.
const oidcCodeStep = (username: HTMLInputElement, password: HTMLInputElement, code: HTMLInputElement): boolean => {
	if (window.location.hash !== '#oidc2fa') {
		return false
	}
	for (const e of [username, password]) {
		e.required = false
		const label = e.closest('label')
		if (label) {
			label.style.display = 'none'
		}
	}
	const label = code.closest('label')
	if (label) {
		label.style.display = 'block'
	}
	code.required = true
	return true
}

// oidcCodeStepEnd removes "#oidc2fa", so a reload shows the normal login form.
const oidcCodeStepEnd = () => {
	window.history.replaceState(null, '', window.location.pathname + window.location.search)
}

// oidcCSRFTokenTake keeps the CSRF token that the server passes in a short-lived
// cookie after a login through single sign-on, as the login form would, and
// returns the login address passed with it.
const oidcCSRFTokenTake = (kind: string): string | undefined => {
	const prefix = kind + 'oidccsrf='
	const c = document.cookie.split('; ').find(s => s.startsWith(prefix))
	if (!c) {
		return
	}
	document.cookie = prefix + '; Max-Age=0; Path=' + window.location.pathname.replace(/[^/]*$/, '')
	const v = decodeURIComponent(c.substring(prefix.length))
	const i = v.indexOf(' ')
	try {
		window.localStorage.setItem(kind + 'csrftoken', i < 0 ? v : v.substring(0, i))
	} catch (err) {
		console.log('saving csrf token in localStorage', err)
	}
	return i < 0 ? undefined : v.substring(i + 1)
}

const errmsg = (err: unknown) => ''+((err as any).message || '(no error message)')

const localStorageGet = (k: string): string | null => {
	try {
		return window.localStorage.getItem(k)
	} catch (err) {
		return null
	}
}

const localStorageRemove = (k: string) => {
	try {
		return window.localStorage.removeItem(k)
	} catch (err) {
	}
}

// The login functions of the API of each web interface.
interface loginClient {
	LoginOIDCEnabled: () => Promise<boolean>
	LoginPrep: () => Promise<string>
	Login: (loginToken: string, username: string, password: string, code: string) => Promise<string>
}

const popupStyle = {backgroundColor: 'white', borderRadius: '.25em', padding: '1em', boxShadow: '0 0 20px rgba(0, 0, 0, 0.1)', border: '1px solid #ddd', maxWidth: '95vw', overflowX: 'auto', maxHeight: '95vh', overflowY: 'auto'}

const loginStyles = {
	overlay: style({position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: '#eee', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: '1', animation: 'fadein .15s ease-in'}) as ElemArg,
	reason: style({marginBottom: '2ex', textAlign: 'center'}) as ElemArg,
	popup: style({...popupStyle, marginBottom: '20vh'}) as ElemArg,
}

// loginForm covers the page with a login form until the user has logged in, and
// returns the CSRF token, also kept in the local storage. Kind is "webmail",
// "webaccount" or "webadmin". Webadmin takes an empty username, for the admin
// password.
const loginForm = (kind: string, title: string, client: loginClient, reason: string, styles = loginStyles): Promise<string> => {
	return new Promise<string>((resolve: (v: string) => void, _) => {
		const origFocus = document.activeElement
		const isAdmin = kind === 'webadmin'
		let reasonElem: HTMLElement
		let fieldset: HTMLFieldSetElement
		let autosize: HTMLElement
		let username: HTMLInputElement
		let password: HTMLInputElement
		let code: HTMLInputElement
		let codeLabel: HTMLElement
		let codeStep = false // Completing a login through single sign-on with the code.
		let sso: HTMLElement
		const root = dom.div(
			styles.overlay,
			dom.div(
				style({display: 'flex', flexDirection: 'column', alignItems: 'center'}),
				reasonElem=reason ? dom.div(styles.reason, reason) : dom.div(),
				dom.div(
					styles.popup,
					dom.form(
						async function submit(e: SubmitEvent) {
							e.preventDefault()
							e.stopPropagation()

							reasonElem.remove()

							try {
								fieldset.disabled = true
								const loginToken = await client.LoginPrep()
								const token = await client.Login(loginToken, codeStep ? '' : username.value, codeStep ? '' : password.value, code.value)
								// Taking also removes the cookie with the same token.
								const address = codeStep ? oidcCSRFTokenTake(kind) || '' : username.value
								try {
									window.localStorage.setItem(kind + 'csrftoken', token)
									if (kind === 'webaccount') {
										window.localStorage.setItem('webaccountaddress', address)
									}
								} catch (err) {
									console.log('saving csrf token in localStorage', err)
								}
								if (codeStep) {
									oidcCodeStepEnd()
								}
								root.remove()
								if (origFocus && origFocus instanceof HTMLElement && origFocus.parentNode) {
									origFocus.focus()
								}
								resolve(token)
							} catch (err) {
								if (codeStep && (err as {code?: string}).code === 'user:oidcExpired') {
									window.alert('Error: ' + errmsg(err))
									oidcCodeStepEnd()
									window.location.reload()
									return
								}
								if ((err as {code?: string}).code === 'user:totpRequired') {
									codeLabel.style.display = 'block'
									code.required = true
									code.focus()
									return
								}
								console.log('login error', err)
								window.alert('Error: ' + errmsg(err))
							} finally {
								fieldset.disabled = false
							}
						},
						fieldset=dom.fieldset(
							dom.h1(title),
							dom.label(
								style({display: 'block', marginBottom: '2ex'}),
								dom.div(isAdmin ? 'Email address of an account with admin rights' : 'Email address', style({marginBottom: '.5ex'})),
								autosize=dom.span(dom._class('autosize'),
									username=dom.input(
										isAdmin ? [] : attr.required(''),
										attr.autocomplete('email'),
										attr.placeholder(isAdmin ? 'empty for the admin password' : 'jane@example.org'),
										function change() { autosize.dataset.value = username.value },
										function input() { autosize.dataset.value = username.value },
									),
								),
							),
							dom.label(
								style({display: 'block', marginBottom: '2ex'}),
								dom.div('Password', style({marginBottom: '.5ex'})),
								password=dom.input(attr.type('password'), attr.autocomplete('current-password'), attr.required('')),
							),
							codeLabel=dom.label(
								style({display: 'none', marginBottom: '2ex'}),
								dom.div('Two-factor authentication code, or a recovery code', style({marginBottom: '.5ex'})),
								code=dom.input(attr.autocomplete('one-time-code')),
							),
							dom.div(
								style({textAlign: 'center'}),
								dom.submitbutton('Login'),
							),
							sso=dom.div(
								style({textAlign: 'center', marginTop: '1ex', display: 'none'}),
								dom.a(attr.href('oidc/login'), 'Log in with single sign-on'),
							),
						),
					)
				)
			)
		)
		document.body.appendChild(root)
		client.LoginOIDCEnabled().then(ok => { if (ok) { sso.style.display = '' } }, err => console.log('checking single sign-on', err))
		codeStep = oidcCodeStep(username, password, code)
		if (codeStep) {
			code.focus()
		} else {
			username.focus()
		}
	})
}

// popupStyled shows kids in a centered div on top of a transparent overlay on top of
// the window. Clicking the overlay or hitting Escape closes the popup. Returns a
// function that removes the popup. Closed is called once, before it is removed.
const popupStyled = (overlay: ElemArg, content: ElemArg, closed: () => void, ...kids: ElemArg[]) => {
	const origFocus = document.activeElement
	const close = () => {
		if (!root.parentNode) {
			return
		}
		closed()
		root.remove()
		if (origFocus && origFocus instanceof HTMLElement && origFocus.parentNode) {
			origFocus.focus()
		}
	}
	let contentElem: HTMLElement
	const root = dom.div(
		overlay,
		function keydown(e: KeyboardEvent) {
			if (e.key === 'Escape') {
				e.stopPropagation()
				close()
			}
		},
		function click(e: MouseEvent) {
			e.stopPropagation()
			close()
		},
		contentElem=dom.div(
			attr.tabindex('0'),
			content,
			function click(e: MouseEvent) {
				e.stopPropagation()
			},
			kids,
		)
	)
	document.body.appendChild(root)
	contentElem.focus()
	return close
}

// The functions below are for the account and admin pages.

// popup is popupStyled with a white background. Scrollbars are automatically added.
const popup = (...kids: ElemArg[]) => popupStyled(
	style({position: 'fixed', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(0, 0, 0, 0.1)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: '1'}),
	style(popupStyle),
	() => {},
	...kids,
)

// check disables elem until p is done, and shows an alert if it fails.
const check = async <T>(elem: {disabled: boolean}, p: Promise<T>): Promise<T> => {
	try {
		elem.disabled = true
		return await p
	} catch (err) {
		console.log({err})
		window.alert('Error: ' + errmsg(err))
		throw err
	} finally {
		elem.disabled = false
	}
}

// When white-space is relevant, e.g. for email addresses (e.g. "  "@example.org).
const prewrap = (...l: string[]) => dom.span(style({whiteSpace: 'pre-wrap'}), l)

type Crumb = {text: string, path: string} | string

const crumblink = (text: string, path: string) => {
	return {
		text: text,
		path: path
	}
}

// pageHeader returns the links to the pages above the current one, as title, and a
// logout button. It also sets the window title.
const pageHeader = (kind: string, version: string, client: {Logout: () => Promise<void>}, user: ElemArg, l: Crumb[]) => {
	const crumbs = l.map(e => typeof e === 'string' ? {text: productTitled(e, version), path: ''} : {text: productTitled(e.text, version), path: e.path})
	document.title = crumbs.map(e => e.text).join(' - ')

	return [
		dom.div(
			style({float: 'right'}),
			user,
			' ',
			dom.clickbutton('Logout', attr.title('Logout, invalidating this session.'), async function click(e: MouseEvent) {
				const b = e.target! as HTMLButtonElement
				try {
					b.disabled = true
					await client.Logout()
				} catch (err) {
					console.log('logout', err)
					window.alert('Error: ' + errmsg(err))
				} finally {
					b.disabled = false
				}

				localStorageRemove(kind + 'address')
				localStorageRemove(kind + 'csrftoken')
				// Reload so all state is cleared from memory.
				window.location.reload()
			}),
		),
		dom.h1(crumbs.map((e, index) => [index === 0 ? [] : ' / ', e.path ? dom.a(e.text, attr.href(e.path)) : prewrap(e.text)])),
		dom.br()
	]
}

const pageFooter = (version: string, goos: string, goarch: string) =>
	dom.div(
		style({marginTop: '6ex', opacity: 0.75}),
		productName(version) === 'mox' ? [dom.a(attr.href('https://www.xmox.nl'), attr.rel('noopener noreferrer'), 'mox'), ' '] : [],
		version, ' ',
		goos, '/', goarch,
		', ', dom.a(attr.href('licenses.txt'), 'licenses')
	)

const second = 1000*1000*1000
const minute = 60*second
const hour = 60*minute
const day = 24*hour
const week = 7*day

// parseDuration parses a whole number with a unit, e.g. "3d", into nanoseconds, as
// used by Go. An empty string is 0.
const parseDuration = (s: string) => {
	if (!s) { return 0 }
	const m = s.match(/^([0-9]+)([wdhms])$/)
	if (!m) {
		throw new Error('bad duration "'+s+'", expected a whole number and a unit, e.g. "3d"')
	}
	return parseInt(m[1])*{w: week, d: day, h: hour, m: minute, s: second}[m[2] as 'w'|'d'|'h'|'m'|'s']
}

// formatDuration is the reverse of parseDuration. With goDuration, only units that Go
// parses are used, not weeks and days.
const formatDuration = (v: number, goDuration?: boolean) => {
	if (v === 0) {
		return ''
	}
	const is = (period: number) => v > 0 && Math.round(v/period) === v/period
	const format = (period: number, s: string) => ''+(v/period)+s
	if (!goDuration && is(week)) { return format(week, 'w') }
	if (!goDuration && is(day)) { return format(day, 'd') }
	if (is(hour)) { return format(hour, 'h') }
	if (is(minute)) { return format(minute, 'm') }
	return format(second, 's')
}

// randomPassword returns a password of 12 random characters.
const randomPassword = () => {
	const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*-_;:,<.>/'
	const b = new Uint8Array(1)
	let s = ''
	while (s.length < 12) {
		self.crypto.getRandomValues(b)
		// Values past the last multiple of the length would make the first characters more likely.
		if (b[0] < 256 - 256%chars.length) {
			s += chars[b[0]%chars.length]
		}
	}
	return s
}

const domainName = (d: {ASCII: string, Unicode: string}) => d.Unicode || d.ASCII

const domainString = (d: {ASCII: string, Unicode: string}) => d.Unicode ? d.Unicode+" ("+d.ASCII+")" : d.ASCII

const box = (color: string, ...l: ElemArg[]) => [
	dom.div(
		style({
			display: 'inline-block',
			padding: '.125em .25em',
			backgroundColor: color,
			borderRadius: '3px',
			margin: '.5ex 0',
		}),
		l,
	),
	dom.br(),
]

const formatQuotaSize = (v: number) => {
	if (v === 0) {
		return '0'
	}
	const m = 1024*1024
	const g = m*1024
	const t = g*1024
	if (Math.floor(v/t)*t === v) {
		return ''+(v/t)+'t'
	} else if (Math.floor(v/g)*g === v) {
		return ''+(v/g)+'g'
	} else if (Math.floor(v/m)*m === v) {
		return ''+(v/m)+'m'
	}
	return ''+v
}

// routePages shows the page for the hash in the URL in elem, now and when it changes.
// Render gets the parts of the hash between slashes, decoded.
const routePages = (elem: HTMLElement, render: (t: string[]) => Promise<HTMLElement>) => {
	let curhash: string | undefined // Of the page shown.
	let last = 0 // Only the last page asked for is shown: an earlier one can be done later.

	const hashChange = async () => {
		const hash = window.location.hash
		if (curhash === hash) {
			last++
			elem.classList.remove('loading')
			return
		}
		const n = ++last
		elem.classList.add('loading')
		try {
			const root = await render(hash.replace(/^#/, '').split('/').map(decodeURIComponent))
			if (n !== last) {
				return
			}
			if ((window as any).moxBeforeDisplay) {
				(window as any).moxBeforeDisplay(root)
			}
			dom._kids(elem, root)
			curhash = hash
		} catch (err) {
			console.log({err})
			if (n !== last) {
				return
			}
			window.alert('Error: ' + errmsg(err))
			// Back to the page still shown, or to the start page if there is none yet.
			window.location.hash = curhash || ''
		}
		elem.classList.remove('loading')
	}
	window.addEventListener('hashchange', hashChange)
	hashChange()
}
