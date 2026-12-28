# Limits of wiqa for PHP

What this package does not see, what it may refuse though nobody meant harm, and what to do in each case. The short list is in the [README](README.md#limits).

## Not seen

- PHP's own functions where the class that calls them is not reached (see [Calls to guard yourself](#calls-to-guard-yourself)): `\exec(...)`, `use function exec`, backticks, code without a namespace, `include`. Also calls that vendor packages make, redirects that curl follows by itself, and the objects `new Process(...)`, `SoapClient`, `mysqli`, `new PDO(...)` and Doctrine's `getNativeConnection()`.
- `unserialize()` is judged where a class of your app calls it; elsewhere put `Wiqa::data($text)` around the text. It knows text that was sent as it stands, in base64, hex or compressed, and the first megabyte of an uploaded file that is still where PHP put it. Text that the app decrypts first is not known. A call that names its `allowed_classes` is left to you, but a value that is itself a serialized object, plain or in base64, is refused at the door before your code runs: where a page needs one, put that path in `paths`. XML with entities that name outside files is refused in the request, uploaded files included, but not inside an archive (`.docx`, `.xlsx`) and not when the app fetches it from somewhere else. A document that only names a DTD elsewhere (`<!DOCTYPE a SYSTEM "...">`), as many honest ones do, passes: read XML with `LIBXML_NONET` and without `LIBXML_DTDLOAD`.
- A value the app changes in a way of its own before it goes into raw SQL or a command: letters after the first quote replaced by others, or the text cut at an uncommon length. Common changes are looked for: Arabic letters, vowels and digits made alike, accents removed, full width signs, another name before the quote, common lengths, the text reversed. Bind the parameters there.
- After `Wiqa::url($url)` the client asks for the name's address again, which a hostile DNS server can answer differently, and it follows redirects by itself. Laravel's and Symfony's own clients connect to the address that was judged and have each redirect judged.
- A host that is a single word without a port (`redis`) and not in a URL is not looked for in what the user sent. `localhost` is.
- Text read back from the database is not remembered from `query()` on persistent PDO connections, or with `PDO::FETCH_LAZY`. On a connection with a statement class of the app's own (`PDO::ATTR_STATEMENT_CLASS`), the values of a prepared statement are not judged: no `ownedBy`, no mass assignment there. The SQL text still is.
- Ownership of records that only decide which other rows are returned (`WHERE order_id IN (SELECT id FROM orders WHERE id = ?)`), and conditions other than `=`, `IN`, `= ANY` and `BETWEEN` on the id (`LIKE`, `<`, `id + 0`). Filter by the owner there.
- Weak password hashing is logged for `md5()`, `sha1()` and `hash()` that a class of your app calls with a password from the request. Such a call that only asks a list of leaked passwords is logged too. Weak token keys are logged for `hash_hmac()` in a class of your app, and in Laravel for the `jwt.secret` setting. What `firebase/php-jwt` or `lcobucci/jwt` are given is not seen.
- In WordPress, `wpdb` calls made before must-use plugins load, direct `mysqli` or PDO calls, and HTTP clients outside WordPress's HTTP API are not watched automatically. Use the guarded calls at those other calls. WordPress HTTP redirects are checked only after a visitor-selected initial destination. A URL changed by another Requests hook after Wiqa's redirect hook is outside this check.

## May be refused by mistake

- A visitor who types a literal piece of the app's own raw SQL into a value that is pasted there (`name,price` or `order by name` in a search built by hand) can be refused. So can a bound value that repeats a part of that same statement with its signs (`price < 100` in a search whose SQL holds `price < 100`): Wiqa sees the text in the statement and does not know that it came from you. And a visitor-chosen column or direction in `ORDER BY` (`name desc`) passes, so allow only the columns you mean.
- JSON whose field names start with `$`, as some .NET and Java APIs send (`$type`, `$values`): they look like MongoDB operators and are refused in block mode. Name `nosql-operator` in `paths` for those addresses.
- A text without spaces that is a regular expression with a nested quantifier (`(a+)+`) is refused in block mode wherever it is sent. Inside a sentence it passes.
- The user's text that is only an internal address (`127.0.0.1`), while the same request makes the app call a service on that address: the call is refused, unless you list the service in `internalHosts`.

## How it runs

- An answer that is streamed has already begun when a refusal comes: the dangerous call does not run and the stream ends, but the status is already sent.
- PHP without a framework, in block mode: the page is held back until it ends or reaches 1 MB, so that a refusal can take its place. A page of type `text/event-stream` or with `X-Accel-Buffering: no` is sent as it is made; any other that has to stream calls `ob_flush()` before `flush()`. Before `readfile()` of a large file call `while (ob_get_level()) ob_end_clean();`, as PHP's manual says, or the file has to fit into the memory. Monitor mode holds nothing, and so does not see what an error page of such an app shows.
- Servers that work on several requests at once in one PHP process (Swoole coroutines, ReactPHP, AMPHP): a second request would join the first. One request at a time per process is what PHP-FPM, Apache, `php -S` and worker mode do.

## Not its job

- An upload whose text needs the file's meaning to be judged (a macro inside an Office file, a crafted font): Wiqa is not an antivirus.
- General rate limiting (requests per minute): use your proxy or your framework's limiter.
