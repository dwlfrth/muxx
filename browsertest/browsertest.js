// Functions for test scripts, see browsertest.go. The web interface is in "frame",
// its window and document are returned by win() and doc().

let frame
const win = () => frame.contentWindow
const doc = () => frame.contentDocument

// Messages of alerts shown and unexpected errors in the web interface. Tests take the
// alerts they expect with alerted(), any others fail the test.
let alerts = []
let confirmed = []
let alertsShown = [] // Never emptied.
let promptAnswer = null // Returned to the next prompts.

const report = (name, error) => fetch('/browsertest/result', {method: 'POST', body: JSON.stringify({Name: name, Error: error})})

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

// Returns the first result of fn that is not false/null/undefined, or fails after 5s.
const until = async (what, fn) => {
	const end = Date.now() + 5000
	for (;;) {
		const v = await fn()
		if (v) {
			return v
		}
		if (Date.now() > end) {
			throw new Error('timeout waiting for ' + what)
		}
		await sleep(10)
	}
}

// Loads the web interface anew, with optional hash.
const load = async (hash) => {
	if (frame) {
		frame.remove()
	}
	frame = document.createElement('iframe')
	frame.style = 'width: 1500px; height: 900px'
	frame.src = appPath + (hash || '')
	const loaded = new Promise(resolve => frame.addEventListener('load', resolve))
	document.body.append(frame)
	await loaded
	hook()
}

// Replaces functions of the web interface that would block it, before its scripts use
// them: they are called from the load event at the earliest. Also after a reload.
const hook = () => {
	const w = frame && win()
	if (!w || w.location.href === 'about:blank' || w.hooked) {
		return
	}
	w.hooked = true
	w.alert = s => { alerts.push(s); alertsShown.push(s) }
	w.confirm = s => { confirmed.push(s); return true }
	w.prompt = () => promptAnswer
	w.addEventListener('error', e => { alerts.push('error: ' + e.message) })
	w.addEventListener('unhandledrejection', e => {
		const err = e.reason
		// Most errors were already shown with an alert.
		if (err && err.stack && !err.code && !alertsShown.some(s => s.includes(err.message))) {
			alerts.push('unhandled rejection: ' + err.stack)
		}
	})
}
setInterval(hook, 1)

// Runs fn, which makes the web interface reload its page, and waits for that.
const reloaded = async (fn) => {
	const d = doc()
	await fn()
	await until('reload', () => doc() !== d && doc().readyState === 'complete' && win().hooked)
}

const text = e => (e.textContent || '').trim()
const visible = e => e.getClientRects().length > 0
const all = (selector, root) => [...(root || doc()).querySelectorAll(selector)].filter(visible)

// Returns the visible button (or other element) with exactly this text.
const button = (s, selector) => until('button ' + s, () => all(selector || 'button').find(e => text(e) === s))
const click = async (s, selector) => (await button(s, selector)).click()

// Enters a value as a user would.
const enter = (e, v) => {
	e.focus()
	e.value = v
	e.dispatchEvent(new (win().Event)('input', {bubbles: true}))
	e.dispatchEvent(new (win().Event)('change', {bubbles: true}))
	e.dispatchEvent(new (win().KeyboardEvent)('keyup', {bubbles: true, key: 'a'}))
}

const key = (k, opts, target) => (target || doc().body).dispatchEvent(new (win().KeyboardEvent)('keydown', {bubbles: true, cancelable: true, key: k, ...opts}))

const equal = (got, exp) => {
	const g = JSON.stringify(got)
	const e = JSON.stringify(exp)
	if (g !== e) {
		throw new Error('got ' + g + ', expected ' + e)
	}
}

// Waits for an alert containing s.
const alerted = async (s) => {
	const i = await until('alert ' + s, () => 1 + alerts.findIndex(a => a.includes(s)))
	alerts.splice(i-1, 1)
}

const call = async (name) => {
	const resp = await fetch('/browsertest/call/' + name, {method: 'POST'})
	if (!resp.ok) {
		throw new Error('call ' + name + ': status ' + resp.status)
	}
}

const test = async (name, fn) => {
	let error = ''
	alerts = []
	confirmed = []
	promptAnswer = null
	try {
		await fn()
		if (alerts.length > 0) {
			error = 'unexpected: ' + alerts.join('\n')
		}
	} catch (err) {
		error = (err.stack || '' + err) + (alerts.length > 0 ? '\nalerts: ' + alerts.join('\n') : '')
	}
	await report(name, error)
}

const run = (fn) => window.addEventListener('load', async () => {
	try {
		await fn()
	} catch (err) {
		await report('script', err.stack || '' + err)
	}
	await report('', '')
})
