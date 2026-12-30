// Tests of webmail.ts, run by TestBrowser, with the messages it delivers. The functions
// are from ../browsertest/browsertest.js.

const items = () => all('.msgItem')
const item = s => until('message ' + s, () => items().find(e => text(e.querySelector('.msgItemSubjectText')).startsWith(s)))
const open = async (s) => {
	(await item(s)).click()
	await until('opened message ' + s, () => all('.msgmeta').find(e => text(e).includes('Subject:' + s)) && !doc().querySelector('.msgElem.loading'))
}
const field = name => all('.composePopup tr').find(e => text(e).startsWith(name + ':'))
const values = name => field(name) ? all('input', field(name)).map(e => e.value) : []
const closeCompose = async () => {
	await click('Close', '.composePopup button')
	// Only asks when there are changes.
	await sleep(50)
	const b = all('button').find(e => text(e) === 'Discard changes')
	if (b) {
		b.click()
	}
	await until('compose closed', () => !doc().querySelector('.composePopup'))
}
const searchbar = () => doc().querySelector('input[placeholder="Search..."], .searchbarActive') || all('input').find(e => e.title.startsWith('Search messages'))
const connected = () => until('messages', () => items().length > 0)

await test('login', async () => {
	await load()
	const [username, password] = await until('login form', () => {
		const l = all('.loginPopup input')
		return l.length >= 2 && l
	})
	enter(username, 'mjl@mox.example')
	enter(password, 'wrong')
	await click('Login')
	await alerted('Error: ')
	enter(password, 'test1234')
	await click('Login')
	await connected()
})

await test('markup in message', async () => {
	await open('markup')
	const markup = '<img src=x onerror=parent.xss=1>'
	const s = text(doc().querySelector('.msgElem'))
	equal(s.split(markup).length-1 >= 4, true) // From, subject, attachment, text.
	const links = all('.textmulti a')
	equal(links.map(e => [e.getAttribute('href'), e.rel, e.target]), [['http://link.example/?a=1&b=2', 'noopener noreferrer', '_blank']])
	equal(all('.textmulti .quoted2').map(text), ['> quoted'])
	await sleep(50)
	equal(window.xss === undefined, true)
})

await test('all attachments can be shown', async () => {
	await open('five attachments')
	await click('More...', '.inlineAttachmentsSeparator button')
	equal(all('a[download]').filter(e => text(e).includes('.bin')).length, 5)
})

// The page for a message by itself, and the text in it, load the message as a
// script, parsedmessage.js, which is refused for other origins.
await test('message in its own page', async () => {
	await open('five attachments')
	const id = all('a[download]')[0].getAttribute('href').split('/')[1]
	const f = doc().createElement('iframe')
	f.src = 'msg/' + id + '/msgtext'
	doc().body.append(f)
	// A document that is still loading has no body yet.
	const body = e => e && e.contentDocument && e.contentDocument.body
	await until('message page', () => body(f) && text(body(f)).includes('five attachments'))
	await until('message text', () => {
		const inner = body(f.contentDocument.querySelector('iframe'))
		return inner && text(inner).includes('hi')
	})
	f.remove()
})

await test('text with many links', async () => {
	const start = Date.now()
	await open('many links')
	equal(Date.now() - start < 4000, true)
})

await test('reply after reply all', async () => {
	await open('to several')
	const from = '"A \\"B\\" C" <a@other.example>'
	await click('Reply all')
	await until('compose', () => field('To'))
	equal(values('To'), [from, '<b@other.example>'])
	equal(values('Cc'), ['<c@other.example>'])
	await closeCompose()
	await click('Reply')
	await until('compose', () => field('To'))
	equal(values('To'), [from])
	equal(values('Cc'), [])
	await closeCompose()
})

await test('reply to message without date', async () => {
	await open('to several') // Without Date header.
	equal(all('.msgmeta [title]').some(e => e.title.includes('Date header in message: (missing/invalid)')), true)
	await click('Reply')
	await until('compose', () => field('To'))
	const quote = doc().querySelector('.composePopup textarea').value
	equal([quote, quote.includes(', ' + new Date().getFullYear() + ' at ')], [quote, true])
	await closeCompose()
})

await test('warnings about sender and recipients', async () => {
	for (const s of ['other case', 'by alias']) {
		await open(s)
		await click('Reply all')
		await until('compose', () => field('To'))
		equal([s, confirmed], [s, []])
		await closeCompose()
	}

	await open('to several')
	equal(all('.msgmeta').some(e => text(e).includes('You know this name') || text(e).includes('Differs from')), false)
	await click('Reply all')
	await until('compose', () => field('To'))
	equal(confirmed, [])
	await closeCompose()

	await open('hidden copy')
	const meta = text(all('.msgmeta')[0])
	equal([meta.includes('with another address, <known@other.example>'), meta.includes('Jan 02 2015')], [true, true])
	const note = () => text(doc().querySelector('.composePopup')).includes('which can differ from the HTML version')
	await click('Reply')
	await until('compose', () => field('To'))
	equal(note(), false)
	await closeCompose()
	await click('HTML')
	await click('Reply all')
	await until('compose', () => field('To'))
	equal([note(), doc().querySelector('.composePopup textarea').value.includes('> in text')], [true, true])
	equal(confirmed.length, 1)
	equal(confirmed[0].includes('hidden (Bcc) recipient'), true)
	await closeCompose()
})

await test('unsubscribe', async () => {
	await open('newsletter by mail')
	await click('Unsubscribe')
	await until('compose', () => field('To'))
	equal([values('To'), values('Subject')], [['stop@other.example'], ['stop']])
	await closeCompose()

	// A URL that Go parses and the browser does not is not used.
	await open('newsletter with bad url')
	await click('Unsubscribe')
	await until('compose', () => field('To'))
	equal(values('Subject'), ['badurl'])
	await closeCompose()

	// Not really signed: refused by the server, then offered as page.
	await open('newsletter by request')
	let opened = ''
	win().open = url => { opened = url }
	await click('Unsubscribe')
	await until('opened page', () => opened)
	equal(opened, 'https://list.example/u')
	equal(confirmed.map(s => s.includes('list.example')), [true, true])
	equal(confirmed[1].includes('no valid dkim signature'), true)
})

await test('threads', async () => {
	const subject = e => text(e.querySelector('.msgItemSubjectText'))
	const inThread = () => items().filter(e => /\bt[0-9]$/.test(subject(e)))
	const subjects = () => inThread().map(subject)
	await item('thread')
	equal(subjects(), ['thread t1', '↳ t2'])
	await call('reply3')
	await until('new reply', () => subjects().length === 3)
	equal(subjects(), ['thread t1', '↳ t2', '↳ t3'])

	// Remove the middle message, the others stay in the thread.
	const find = s => items().find(e => text(e).includes(s))
	find('↳ t2').click()
	await until('opened', () => text(doc().querySelector('.msgElem')).includes('Subject:Re: thread'))
	key('D')
	await until('removed', () => subjects().length === 2)
	equal(confirmed.length, 1)
	equal(subjects(), ['thread t1', '↯ t3'])

	// Collapse and expand.
	find('thread t1').click()
	key('C')
	await until('collapsed', () => subjects().length === 1)
	await call('reply4')
	await until('count', () => text(find('thread t1')).includes('3'))
	key('C')
	await until('expanded', () => subjects().length === 3)

	// Expanding stays, also when the change for collapsing just before arrives late: the
	// request to expand is held until after it.
	const send = win().XMLHttpRequest.prototype.send
	let collapsing, release
	win().XMLHttpRequest.prototype.send = function(...args) {
		const m = /^{"params":\[\[[0-9]+\],(true|false)\]}$/.exec(args[0]) // Of ThreadCollapse.
		collapsing = collapsing || m && m[1] === 'true'
		if (collapsing && m && m[1] === 'false') {
			release = () => send.apply(this, args)
		} else {
			send.apply(this, args)
		}
	}
	key('C')
	key('C')
	await until('request to expand', () => release)
	win().XMLHttpRequest.prototype.send = send
	await sleep(300)
	const modes = all('select').find(e => e.getAttribute('aria-label') === 'Thread modes.')
	enter(modes, 'unread')
	enter(modes, 'on')
	equal(subjects().length, 3)
	release()

	// A thread moved away is no longer shown, until a new message comes in.
	find('thread t1').click()
	key('S')
	await sleep(50)
	key('m')
	await until('marked read', () => inThread().every(e => win().getComputedStyle(e).fontWeight < 700))
	enter(modes, 'unread')
	// All messages are read, so the thread is collapsed.
	await until('read thread collapsed', () => subjects().length === 1)
	enter(modes, 'on')
	await until('expanded again', () => subjects().length === 3)
	find('thread t1').click()
	key('S')
	await sleep(50)
	key('a')
	await until('archived', () => subjects().length === 0)
})

await test('search', async () => {
	const words = () => doc().querySelector('#searchWords').value
	const search = searchbar()
	search.click()
	// After an empty quoted string, the rest was ignored.
	enter(search, '"" foo "a b" -bar')
	await until('search form', () => doc().querySelector('#searchWords'))
	equal(words(), 'foo "a b" -bar')
	enter(search, 'start:2024-3-5 end:2024-3-6 l:todo f:a@other.example minsize:1kb h:X-Test:v')
	const dates = all('input[type=date]').map(e => e.value)
	equal(doc().querySelector('#searchFrom').value, 'a@other.example')
	enter(doc().querySelector('#searchSubject'), 'to "x y"')
	equal(dates, ['2024-03-05', '2024-03-06'])
	equal(search.value, 'f:a@other.example start:2024-03-05 end:2024-03-06' + ' s:to s:"x y" l:todo h:X-Test:v minsize:1kb')

	enter(search, 's:"five attachments"')
	await click('Search')
	await until('results', () => items().length === 1)
	await item('five')

	// Other messages do not match.
	enter(search, 'end:2024-1-1')
	await click('Search')
	await until('no results', () => items().length === 0)
	const now = new Date()
	const pad = v => String(v).padStart(2, '0')
	enter(search, 'start:' + [now.getFullYear(), pad(now.getMonth()+1), pad(now.getDate())].join('-') + ' percent')
	await click('Search')
	await item('in percent mailbox')
})

await test('percent sign in mailbox name', async () => {
	(await until('mailbox', () => all('.mailboxItem').find(e => text(e).startsWith('100%')))).click()
	await item('in percent mailbox')
	await until('hash', () => win().location.hash.startsWith('#100%'))
	await load(win().location.hash)
	await item('in percent mailbox')
	await load('#%zz') // Not an encoding, ignored.
	await until('connected', () => all('.mailboxItem').length > 0)
})

// Without a message, such a name was read back as mailbox "Sales", message 2024.
await test('mailbox name ending like a message', async () => {
	const active = () => all('.mailboxItem.active').find(e => text(e).startsWith('Sales,2024'))
	;(await until('mailbox', () => all('.mailboxItem').find(e => text(e).startsWith('Sales,2024')))).click()
	await until('hash', () => win().location.hash === '#Sales,2024,0')
	await load(win().location.hash)
	await until('mailbox opened again', active)
	equal(win().location.hash, '#Sales,2024,0')
})

await test('create mailbox', async () => {
	await load()
	await connected()
	doc().querySelector('[aria-label="Mailboxes actions"]').click()
	await click('Create mailbox')
	equal(doc().activeElement.tagName, 'INPUT')
	doc().activeElement.value = 'New'
	await click('Create')
	await until('mailbox', () => all('.mailboxName').find(e => text(e) === 'New'))

	// Dropping something other than messages.
	const mb = all('.mailboxItem').find(e => text(e).startsWith('New'))
	const dt = new (win().DataTransfer)()
	dt.setData('text/plain', 'x')
	const drop = () => mb.dispatchEvent(new (win().DragEvent)('drop', {bubbles: true, cancelable: true, dataTransfer: dt}))
	drop()
	await sleep(50)

	// Messages named by a drag from elsewhere are not moved, those dragged here are.
	await open('five attachments')
	const id = parseInt(all('a[download]')[0].getAttribute('href').split('/')[1])
	dt.setData('application/vnd.mox.messages', JSON.stringify([[0, id]]))
	drop()
	await sleep(200)
	;(await item('five attachments')).dispatchEvent(new (win().DragEvent)('dragstart', {bubbles: true, cancelable: true, dataTransfer: dt}))
	drop()
	await until('moved', () => !items().some(e => text(e).includes('five attachments')))
})

await test('paste in reply-to', async () => {
	await load('#compose ' + encodeURIComponent('mailto:b@other.example'))
	await until('compose', () => field('To'))
	await click('ReplyTo', '.composePopup button')
	const input = (await until('reply-to', () => field('Reply-To'))).querySelector('input')
	const dt = new (win().DataTransfer)()
	dt.setData('text/plain', 'a@other.example, c@other.example')
	// Not handled by the page: the browser pastes, into the one field.
	equal(input.dispatchEvent(new (win().ClipboardEvent)('paste', {bubbles: true, cancelable: true, clipboardData: dt})), true)
	equal(values('Reply-To').length, 1)
	await closeCompose()
})

await test('draft and send', async () => {
	await load('#compose ' + encodeURIComponent('mailto:b@other.example?subject=100%25&cc=c@other.example&body=hello'))
	await until('compose', () => field('To'))
	equal([values('To'), values('Cc'), values('Subject')], [['b@other.example'], ['c@other.example'], ['100%']])
	enter(doc().querySelector('.composePopup textarea'), 'changed')
	await click('Save', '.composePopup button')
	await until('draft saved', () => /,compose:[0-9]+$/.test(win().location.hash))
	await click('Close', '.composePopup button')
	await until('compose closed', () => !doc().querySelector('.composePopup'))

	;(await until('drafts', () => all('.mailboxItem').find(e => text(e).startsWith('Drafts')))).click()
	await open('100%')
	await click('Edit')
	await until('compose', () => field('To'))
	equal([values('To'), values('Cc'), doc().querySelector('.composePopup textarea').value.trim()], [['<b@other.example>'], ['<c@other.example>'], 'changed'])
	await click('Send', '.composePopup button')
	await until('sent', () => !doc().querySelector('.composePopup'))
	;(await until('sent mailbox', () => all('.mailboxItem').find(e => text(e).startsWith('Sent')))).click()
	await item('100%')
})
