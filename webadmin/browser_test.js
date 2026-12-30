// Tests of admin.ts, run by TestBrowser. The functions are from
// ../browsertest/browsertest.js.

const after = (header, selector) => until(header + ': ' + selector, () => {
	const h = all('h1, h2, h3').find(e => text(e) === header)
	return h && all(selector).find(e => h.compareDocumentPosition(e) & Node.DOCUMENT_POSITION_FOLLOWING)
})
const shown = header => until('page ' + header, () => all('h1, h2').find(e => text(e) === header) && !doc().querySelector('#page.loading'))
const popup = () => [...doc().body.children].at(-1)
const go = async (hash, header) => {
	await load(hash)
	await shown(header)
}
// Waits until a form was saved: its fieldset is disabled while saving.
const saved = async (elem) => {
	await until('saving', () => elem.disabled)
	await until('saved', () => !elem.disabled)
}
const headers = table => all('thead tr:last-child th', table).map(text)

await test('login', async () => {
	await load()
	const inputs = await until('login form', () => {
		const l = all('input')
		return l.length > 0 && l
	})
	enter(inputs.at(-1), 'wrong')
	await click('Login')
	await alerted('Error: ')
	enter(inputs.at(-1), 'moxtest123')
	await click('Login')
	await shown('Domains')
	equal(text(all('h1')[0]), 'Muxx Admin')
})

// Each page loads, without errors.
await test('pages', async () => {
	await go('', 'Domains')
	for (const hash of ['config', 'loglevels', 'accounts', 'accounts/loginattempts', 'accounts/l/mjl', 'accounts/l/mjl/loginattempts', 'domains/mox.example', 'domains/mox.example/dmarc', 'domains/mox.example/dmarc/1', 'domains/mox.example/dnsrecords', 'queue', 'queue/retired', 'webhookqueue', 'webhookqueue/retired', 'tlsrpt', 'tlsrpt/reports', 'tlsrpt/reports/mox.example', 'tlsrpt/results', 'dmarc', 'dmarc/reports', 'dmarc/evaluations', 'dmarc/evaluations/mox.example', 'mtasts', 'dnsbl', 'routes', 'webserver']) {
		const page = doc().querySelector('#page').firstElementChild
		win().location.hash = '#' + hash
		await until('page ' + hash, () => doc().querySelector('#page').firstElementChild !== page && !doc().querySelector('#page.loading'))
		if (text(doc().querySelector('#page')) === 'page not found') {
			throw new Error('page not found: ' + hash)
		}
	}
	win().location.hash = '#unknown'
	await until('not found', () => text(doc().querySelector('#page')) === 'page not found')
})

await test('account name with special characters', async () => {
	await go('#accounts', 'Add account')
	await click('100%?#', 'a')
	await shown('Addresses')
	await until('address', () => all('td').find(e => text(e) === 'odd@mox.example'))
})

await test('generated password', async () => {
	await go('#accounts/l/mjl', 'Addresses')
	const input = await until('password', () => doc().querySelector('input[autocomplete=new-password]'))
	input.focus()
	input.dispatchEvent(new (win().Event)('focus'))
	await click('Generate random password')
	equal(input.value.length, 12)
})

await test('add domain', async () => {
	await go('', 'Add domain')
	const form = await after('Add domain', 'form')
	const [domain, account] = all('input', form)
	enter(domain, 'XN--74H.Example')
	enter(account, 'mjl')
	await click('Add domain', 'button')
	await until('domain page', () => win().location.hash !== '')
	equal(decodeURIComponent(win().location.hash), '#domains/☺.example')
	await shown('Danger')
})

await test('disable and enable domain', async () => {
	await go('#domains/mox.example', 'Danger')
	await reloaded(() => click('Disable domain'))
	await reloaded(() => click('Enable domain'))
	await until('enabled', () => all('button').find(e => text(e) === 'Disable domain'))
})

await test('reporting addresses', async () => {
	await go('#domains/mox.example', 'Danger')
	for (const header of ['DMARC reporting address', 'TLS reporting address']) {
		const form = await after(header, 'form')
		const fieldset = form.querySelector('fieldset')
		const [localpart, , mailbox] = all('input', form)
		const save = () => all('button', form).find(e => text(e) === 'Save').click()
		enter(localpart, 'mjl')
		enter(form.querySelector('select'), 'mjl')
		enter(mailbox, 'Reports')
		save()
		await alerted('Do not forget to update the DNS records')
		// Only the mailbox: no DNS change.
		enter(mailbox, 'Reports2')
		save()
		await saved(fieldset)
		enter(localpart, '')
		save()
		await alerted('Do not forget to update the DNS records')
		equal(mailbox.value, '')
	}
})

await test('dkim key lifetime', async () => {
	await go('#domains/mox.example', 'Danger')
	await click('Add key/selector')
	await shown('Add DKIM key/selector')
	const lifetime = all('input', popup()).find(e => e.value === '3d')
	enter(lifetime, '1.5h')
	const submit = popup().querySelector('form button[type=submit], form button:not([type])')
	submit.click()
	await alerted('bad duration')
})

// Go's form of a duration, as in config files written by earlier versions, can be
// saved. A value that cannot gets an alert.
await test('dkim selectors', async () => {
	await go('#domains/mox.example', 'Danger')
	await click('Add key/selector')
	await shown('Add DKIM key/selector')
	enter(all('input', popup())[0], 'browsertest')
	const submit = popup().querySelector('form button[type=submit], form button:not([type])')
	await reloaded(() => submit.click())
	await alerted('Selector added')
	const form = await after('DKIM', 'form')
	const lifetime = () => all('input', all('tr', form).find(e => text(e).startsWith('browsertest'))).at(-1)
	equal(lifetime().value, '72h')
	const save = all('button', form).find(e => text(e) === 'Save')
	enter(lifetime(), '72h0m0s')
	save.click()
	await alerted('update DNS records')
	enter(lifetime(), '1.5h')
	save.click()
	await alerted('bad duration')
	await go('#domains/mox.example', 'Danger')
	equal(all('input', all('tr', await after('DKIM', 'form')).find(e => text(e).startsWith('browsertest'))).at(-1).value, '72h')
})

await test('dmarc report list', async () => {
	await load('#domains/mox.example/dmarc')
	await until('newest', () => text(doc().querySelector('#page')).includes('newer.example'))
	equal(text(doc().querySelector('#page')).includes('older.example'), false)
	equal(text(doc().querySelector('#page')).includes('Too many reports to show'), true)
})

await test('suppressed reporting addresses', async () => {
	for (const hash of ['#dmarc/evaluations', '#tlsrpt/results']) {
		await go(hash, 'Suppressed reporting addresses')
		const form = await after('Suppressed reporting addresses', 'form')
		equal(form.querySelector('input[type=date]').value.length, 10)
		enter(form.querySelector('input'), 'reports@other.example')
		await reloaded(() => form.querySelector('button').click())
		await until('address', () => all('td').find(e => text(e) === 'reports@other.example'))
		await reloaded(() => click('Extend for 1 month'))
		await reloaded(() => click('Remove'))
		await until('removed', () => all('td').find(e => text(e) === 'No suppressed reporting addresses.'))
	}
})

await test('dnsbl zones', async () => {
	await go('#dnsbl', 'DNSBL zones to monitor only')
	const textarea = doc().querySelector('textarea')
	enter(textarea, 'bad zone')
	await click('Save')
	await alerted('Error: ')
	enter(textarea, '')
	await reloaded(() => click('Save'))
})

await test('queue', async () => {
	await go('#queue', 'Messages')
	const cells = await until('messages', () => {
		const l = all('table.hover tbody td').map(text).filter(s => s.startsWith('x@'))
		return l.length > 0 && l
	})
	equal(cells.sort(), ['x@1::', 'x@10.0.0.1', 'x@1:2:3:4:5:6:7:8', 'x@2001:0:0:1::1', 'x@2001:db8:0:1:1:1:1:1', 'x@2001:db8::1', 'x@::1'].sort())

	// Nothing selected.
	await click('Now')
	await alerted('No messages selected')
	await click('Change')
	await alerted('No messages selected')

	await click('Details')
	await shown('Details')
	popup().click()

	const row = all('table.hover tbody tr').find(e => text(e).includes('x@::1'))
	row.querySelector('input[type=checkbox]').click()
	await click('More...')
	equal(all('button').filter(e => text(e) === '16h').length, 2)
	await reloaded(() => click('30m'))
	await alerted('1 message(s) updated')
})

await test('queue filter error', async () => {
	await go('#queue', 'Messages')
	const input = all('input[form=queuefilter]').find(e => e.title.startsWith('Example: "<-1h"'))
	enter(input, 'bad')
	input.form.requestSubmit()
	await alerted('Error: ')
	equal(doc().querySelectorAll('.loadstart').length, 0)
})

await test('retired messages', async () => {
	await go('#queue/retired', 'Retired messages')
	const table = doc().querySelector('table.hover')
	const cells = all('tbody td', table).map(text)
	const h = headers(table)
	equal([cells[h.indexOf('Transport')], cells[h.indexOf('Require TLS')]], ['direct', 'Yes'])
})

await test('retired webhooks', async () => {
	await go('#webhookqueue/retired', 'Retired webhooks')
	const order = () => ['first', 'second'].sort((a, b) => text(doc().body).indexOf(a + '.example') - text(doc().body).indexOf(b + '.example'))
	equal(order(), ['first', 'second'])
	const select = all('select').find(e => [...e.options].some(o => o.text.startsWith('Last activity')))
	const asc = [...select.options].find(o => o.text === 'Last activity ↑')
	select.value = asc.value
	select.dispatchEvent(new (win().Event)('change'))
	await until('sorted', () => order()[0] === 'second')
	await click('Details')
	await until('superseded', () => text(popup()).includes('Superseded by webhook ID'))
})

await test('webhooks', async () => {
	await go('#webhookqueue', 'Webhooks')
	await click('Details')
	await until('payload', () => text(popup()).includes('"a": 1'))
	popup().click()
	await click('More...')
	await reloaded(() => click('1h'))
	await alerted('1 hook(s) updated')
})

await test('web handlers', async () => {
	await go('#webserver', 'Handlers')
	const inputs = name => all('input[placeholder="' + name + '"]')
	const add = async () => (await until('add', () => all('button').filter(e => text(e) === 'Add'))).at(-1).click()
	await add()
	enter(inputs('example.org')[0], 'one.example')
	enter(inputs('http://127.0.0.1:8888')[0], 'http://127.0.0.1:1')
	await add()
	enter(inputs('example.org')[1], 'two.example')
	const type = all('select').filter(e => [...e.options].some(o => o.text === 'Static'))[1]
	enter(type, 'Static')
	enter(inputs('web/...')[0], 'web/')
	await click('Move')
	all('button').filter(e => text(e) === '↓')[0].click()
	equal(inputs('example.org').map(e => e.value), ['two.example', 'one.example'])
	const fieldset = doc().querySelector('fieldset')
	await click('Save')
	await saved(fieldset)

	await go('#webserver', 'Handlers')
	equal(inputs('example.org').map(e => e.value), ['two.example', 'one.example'])
	equal(inputs('web/...').map(e => e.value), ['web/'])
})

await test('log levels', async () => {
	await go('#loglevels', 'Add log level setting')
	const form = await after('Add log level setting', 'form')
	enter(form.querySelector('input'), 'smtpserver')
	enter(form.querySelector('select'), 'fatal')
	await reloaded(() => form.querySelector('button').click())
	const row = await until('level', () => all('tr').find(e => e.firstElementChild && text(e.firstElementChild) === 'smtpserver'))
	equal(row.querySelector('select').value, 'fatal')
	await reloaded(() => all('button', row).find(e => text(e) === 'Remove').click())
})

await test('page that fails', async () => {
	await go('', 'Domains')
	win().location.hash = '#domains/unknown.example'
	await alerted('Error: ')
	await until('page back', () => win().location.hash === '' && !doc().querySelector('#page.loading'))
})

await test('logout', async () => {
	await go('', 'Domains')
	await reloaded(() => click('Logout'))
	await until('login form', () => all('button').find(e => text(e) === 'Login'))
	equal(win().localStorage.getItem('webadmincsrftoken'), null)
})
