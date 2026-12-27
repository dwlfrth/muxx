// Tests of account.ts, run by TestBrowser. The functions are from
// ../browsertest/browsertest.js.

// Returns the first element for the selector after the header with this text.
const after = (header, selector) => until(header + ': ' + selector, () => {
	const h = all('h1, h2, h3').find(e => text(e) === header)
	return h && all(selector).find(e => h.compareDocumentPosition(e) & Node.DOCUMENT_POSITION_FOLLOWING)
})
const shown = header => until('page ' + header, () => all('h1, h2').find(e => text(e) === header) && !doc().querySelector('#page.loading'))
const popup = () => [...doc().body.children].at(-1)
const closePopup = () => popup().click()
// Waits until a form was saved: its fieldset is disabled while saving.
const saved = async (elem) => {
	await until('saving', () => elem.disabled)
	await until('saved', () => !elem.disabled)
}

// Loads the first page.
const start = async () => {
	await load()
	await shown('Addresses')
}

await test('login', async () => {
	await load()
	const [username, password] = await until('login form', () => {
		const l = all('input')
		return l.length === 2 && l
	})
	enter(username, 'mjl☺@mox.example')
	enter(password, 'wrong')
	await click('Login')
	await alerted('Error: ')
	enter(password, 'test1234')
	await click('Login')
	await shown('Addresses')
	equal(text(all('h1')[0]), 'Muxx Account')
})

await test('address with slash and percent sign', async () => {
	await start()
	await click('a/100%@mox.example', 'a')
	await shown('Rulesets')
	await click('Add ruleset')
	const inputs = all('tbody input')
	enter(inputs[1], 'friend')
	enter(inputs.at(-2), 'Friends')
	await reloaded(() => click('Save'))
	await until('saved ruleset', () => all('tbody input').find(e => e.value === 'Friends'))
	await click('Muxx Account', 'a')
	await shown('Addresses')
})

await test('page that fails', async () => {
	await start()
	win().location.hash = '#destinations/unknown@mox.example'
	await alerted('destination not found')
	await until('page back', () => win().location.hash === '' && !doc().querySelector('#page.loading'))
	await shown('Addresses')
	win().location.hash = '#destinations/%'
	await alerted('Error: ')
	await until('page back', () => win().location.hash === '' && !doc().querySelector('#page.loading'))
	win().location.hash = '#loginattempts'
	await shown('Login attempts')
	win().location.hash = ''
	await shown('Addresses')
})

await test('suppression list', async () => {
	await start()
	const input = await until('input', () => doc().querySelector('input[form=suppressionAdd]'))
	equal(input.required, true)
	enter(input, 'x@other.example')
	await reloaded(() => click('Add suppression'))
	await until('suppression', () => all('td').find(e => text(e) === 'x@other.example'))
})

await test('fromid login addresses', async () => {
	await start()
	const header = 'Unique SMTP MAIL FROM login addresses ("FromID")'
	const form = () => after(header, 'form')
	await until('add', async () => all('button', await form()).find(e => text(e) === 'Add')).then(b => b.click())
	enter(all('input', await form())[0], 'mjl☺@mox.example')
	all('button', await form()).find(e => text(e) === 'Add').click()
	enter(all('input', await form())[1], 'a/100%@mox.example')
	equal(all('input', await form()).map(e => e.value), ['mjl☺@mox.example', 'a/100%@mox.example'])
	all('button', await form()).find(e => text(e) === 'Remove').click()
	equal(all('input', await form()).map(e => e.value), ['a/100%@mox.example'])
	const fieldset = (await form()).querySelector('fieldset')
	all('button', await form()).find(e => text(e) === 'Save').click()
	await saved(fieldset)
})

await test('periods', async () => {
	await start()
	const form = await after('Keep messages/webhooks retired from queue', 'form')
	const [input] = all('input', form)
	for (const bad of ['1.5h', '1x', 'h', '3']) {
		enter(input, bad)
		all('button', form)[0].click()
		await alerted('bad duration')
	}
	enter(input, '3d')
	all('button', form)[0].click()
	await saved(form.querySelector('fieldset'))
})

await test('outgoing webhook test', async () => {
	await start()
	const form = await after('Outgoing', 'form')
	const [, authorization] = all('input', form)
	all('a', form).find(e => text(e) === 'Basic').click()
	enter(all('input', popup())[0], 'user')
	enter(all('input', popup())[1], 'pässwörd')
	await click('Set')
	equal(new TextDecoder().decode(Uint8Array.from(atob(authorization.value.split(' ')[1]), c => c.charCodeAt(0))), 'user:pässwörd')

	all('button', form).find(e => text(e) === 'Test').click()
	const extra = all('input', popup()).at(-1)
	enter(extra, 'not json')
	equal(popup().querySelector('form').checkValidity(), false)
	enter(extra, '{"key": "it\'s"}')
	equal(popup().querySelector('form').checkValidity(), true)
	equal(text(popup().querySelector('.literal')).includes(`"Extra":{"key":"it'\\''s"}`), true)
	await click('Post')
	await until('response', () => all('td', popup()).find(e => text(e).startsWith('received ') && text(e).includes('"key": "it\'s"')))
	closePopup()
	enter(authorization, '')
})

await test('incoming webhook test', async () => {
	await start()
	const form = await after('Incoming', 'form')
	enter(all('input', form)[0], all('input', await after('Outgoing', 'form'))[0].value)
	all('button', form).find(e => text(e) === 'Test').click()
	const body = popup().querySelector('textarea')
	const orig = body.value
	enter(body, orig.replace('test webhook for incoming message', 'changed subject'))
	equal(text(popup().querySelector('.literal')).includes('changed subject'), true)
	await click('Post')
	await until('response', () => all('td', popup()).find(e => text(e).startsWith('received ') && text(e).includes('changed subject')))
	enter(body, '{')
	await alerted('Error parsing data')
	closePopup()
})

await test('app password', async () => {
	await start()
	;(await after('App passwords', 'button')).click()
	enter(await until('name', () => all('input', popup())[0]), 'Phone')
	popup().querySelector('form button').click()
	await shown('App password for "Phone"')
	equal(/[a-z0-9]{4}(-[a-z0-9]{4}){3}/.test(text(popup())), true)
	closePopup()
	const row = await until('row', () => all('td').find(e => text(e) === 'Phone'))
	row.parentNode.querySelector('button').click()
	await until('removed', () => !all('td').find(e => text(e) === 'Phone'))
	equal(confirmed.length, 1)
})

await test('two-factor authentication and password', async () => {
	await start()
	;(await after('Two-factor authentication', 'button')).click()
	await shown('Enable two-factor authentication')
	const key = text(all('p', popup()).find(e => text(e).startsWith('Key: '))).substring(5).replaceAll(' ', '')
	const bits = [...key].map(c => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('')
	const secret = Uint8Array.from(bits.match(/.{8}/g), b => parseInt(b, 2))
	const step = new DataView(new ArrayBuffer(8))
	step.setUint32(4, Math.floor(Date.now()/30000))
	const hmacKey = await crypto.subtle.importKey('raw', secret, {name: 'HMAC', hash: 'SHA-1'}, false, ['sign'])
	const mac = new DataView(await crypto.subtle.sign('HMAC', hmacKey, step))
	const code = ((mac.getUint32(mac.getUint8(19) & 0xf) & 0x7fffffff) % 1000000).toString().padStart(6, '0')

	enter(popup().querySelector('form input'), code)
	popup().querySelector('form button').click()
	await shown('Two-factor authentication enabled')
	const codes = text(popup().querySelector('pre')).split('\n')
	closePopup()

	const form = await after('Change password', 'form')
	const change = async (code) => {
		const inputs = all('input', form)
		equal(inputs.length, 3)
		inputs[0].focus()
		enter(inputs[0], 'test12345')
		enter(inputs[1], 'test12345')
		enter(inputs[2], code)
		await click('Change password')
	}
	await change('wrong')
	await alerted('Error: ')
	await change(codes[0])
	await saved(form.querySelector('fieldset'))

	promptAnswer = codes[1]
	await click('Disable')
	await until('disabled', () => all('p').find(e => text(e) === 'Not enabled.'))
})

await test('import', async () => {
	await start()
	const form = await after('Import', 'form')
	const files = new (win().DataTransfer)()
	files.items.add(new (win().File)([Uint8Array.from(atob(importZip), c => c.charCodeAt(0))], 'x.zip'))
	form.querySelector('input[type=file]').files = files.files
	await click('Upload and import')
	await until('import done', () => all('div').find(e => text(e) === 'Import finished'))
	equal(all('td').filter(e => text(e) === 'imported').map(e => text(e.nextSibling)), ['1'])
	equal(all('div').filter(e => text(e) === 'unrecognized file unknown (skipping)').length > 0, true)
	await until('form', () => !form.querySelector('fieldset').disabled)
})

await test('logout', async () => {
	await start()
	await reloaded(() => click('Logout'))
	await until('login form', () => all('button').find(e => text(e) === 'Login'))
	equal([win().localStorage.getItem('webaccountcsrftoken'), win().localStorage.getItem('webaccountaddress')], [null, null])
})
