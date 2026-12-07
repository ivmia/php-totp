# Two-factor login in PHP: seven mistakes the test vectors don't catch

The algorithm behind authenticator apps is short, and RFC 6238 ships test vectors for it. Once your function reproduces them, the code generator is right.

The vectors say nothing about the login around it. That is where two-factor usually breaks, and it breaks quietly: every mistake below still lets you scan a QR code, type six digits and get in.

The examples use this package and PDO, but none of the mistakes are specific to it. They apply just as well if you use [spomky-labs/otphp](https://github.com/Spomky-Labs/otphp) or something you wrote yourself.

1. [The same code works twice](#1-the-same-code-works-twice)
2. [A missing secret makes every code predictable](#2-a-missing-secret-makes-every-code-predictable)
3. [Nobody counts the wrong guesses](#3-nobody-counts-the-wrong-guesses)
4. [The session is already logged in](#4-the-session-is-already-logged-in)
5. [The QR code is drawn by someone else](#5-the-qr-code-is-drawn-by-someone-else)
6. [Two-factor is switched on before it is proven to work](#6-two-factor-is-switched-on-before-it-is-proven-to-work)
7. [Recovery codes are treated like ordinary data](#7-recovery-codes-are-treated-like-ordinary-data)

## 1. The same code works twice

A code stays valid for 30 seconds, and for about 90 if you tolerate one step of clock drift on each side. Anyone who sees it in that time, over a shoulder or through a phishing page, can use it again. The RFC is explicit that a verifier must refuse the second use.

Remembering the last accepted time step fixes it, with one catch. If you read the old value, compare, then write the new one, two requests arriving together both pass the comparison. Let the database decide instead:

```php
$step = Totp::verify($user['totp_secret'], $_POST['code'], (int) $user['totp_last']);

if ($step !== null) {
    $claim = $pdo->prepare('UPDATE users SET totp_last = ? WHERE id = ? AND totp_last < ?');
    $claim->execute([$step, $user['id'], $step]);

    if ($claim->rowCount() === 1) {
        // this request, and only this one, used the code
    }
}
```

`totp_last` has to be `NOT NULL DEFAULT 0`. A `NULL` is never less than anything, so nobody would get in.

## 2. A missing secret makes every code predictable

`hash_hmac()` accepts an empty key without complaint. If the secret goes missing on its way to the check, the result is a valid six-digit code that anyone can compute at home.

It goes missing more easily than it sounds. A nullable column cast to string gives `''`. So does a failed decryption, because `openssl_decrypt()` returns `false`:

```php
$secret = (string) openssl_decrypt($row['secret'], 'aes-256-gcm', $key, 0, $iv, $tag);
// rotate $key, forget one server, and $secret is ''
```

Refuse to verify when the secret is empty. This package does, but check the decryption result anyway, so that you find out about it.

## 3. Nobody counts the wrong guesses

Six digits feel like a lot until you do the sum. With one step of drift on each side, three codes are valid at any moment, so each guess has a 3 in 1,000,000 chance.

| Guesses allowed | In one day | Chance of getting in |
| --- | --- | --- |
| 10 per second | 864,000 | about 92% |
| 5 per 15 minutes | 480 | about 0.14% |

Three details decide whether the limit works:

- **Count per account.** An attacker can change IP addresses freely.
- **Start counting after the password is correct.** Otherwise a stranger who only knows a username can lock its owner out.
- **Reset the counter only after a complete login.** If typing the password again clears it, the limit does nothing.

Then add a hard stop. NIST SP 800-63B sets the ceiling at 100 consecutive failures before the authenticator is disabled.

## 4. The session is already logged in

The common shortcut is to set the user id after the password and redirect to the code page:

```php
$_SESSION['user_id'] = $user['id'];        // logged in, as far as the rest of the site knows
header('Location: /two-factor');
```

Every page that checks only `user_id` can now be opened by typing its address. Keep the half-finished login under a name nothing else reads:

```php
// password was correct
session_regenerate_id(true);
$_SESSION['pending'] = ['id' => $user['id'], 'until' => time() + 300];

// code was correct
session_regenerate_id(true);
$_SESSION['user_id'] = $_SESSION['pending']['id'];
unset($_SESSION['pending']);
```

Check `until` before accepting the code. Then look for the side doors: a password reset link that logs the user in, a "remember me" cookie, an API token endpoint, a mobile login. Each of them needs the second step too, or a deliberate decision that it doesn't.

## 5. The QR code is drawn by someone else

Plenty of tutorials show the QR code like this:

```php
<img src="https://qr.example.com/?data=<?= urlencode($uri) ?>">
```

`$uri` contains the secret. This hands it to another company's server and its access logs, and that secret does not expire. Draw the image yourself, with [chillerlan/php-qrcode](https://github.com/chillerlan/php-qrcode) or [endroid/qr-code](https://github.com/endroid/qr-code), and send the page with `Cache-Control: no-store`.

## 6. Two-factor is switched on before it is proven to work

If the account starts asking for codes as soon as the secret is saved, a user who closes the tab without scanning is locked out, and so is one whose phone clock is wrong.

Keep the new secret pending until the user types one valid code from it. Ask for the password and a current code before switching two-factor off or replacing the phone, so that a session left open on a shared computer isn't enough to remove it.

## 7. Recovery codes are treated like ordinary data

A recovery code replaces the second factor, so it deserves the care you give a password. Ten characters are short enough to guess offline from a leaked table if they were stored in plain text or under a fast hash such as SHA-256. Use a salted password hash, and make each code work once:

```php
$codes  = Totp::recoveryCodes();          // show these once
$hashes = Totp::recoveryStore($codes);    // keep only these

$index = Totp::recoveryFind($_POST['recovery'], $hashes);
if ($index !== null) {
    unset($hashes[$index]);               // save the list, then let the user in
}
```

The race from the first section applies here as well: save under a lock or a conditional update. Count wrong recovery codes toward the same limit as wrong app codes, and send the user an e-mail whenever one is used.

## A checklist you can turn into tests

- [ ] The same code is refused the second time, even when both requests arrive together
- [ ] An account with an empty or undecryptable secret never passes
- [ ] After five wrong codes in a row, the right one is refused too
- [ ] After the password but before the code, no signed-in page opens
- [ ] A password reset does not skip the second step
- [ ] The secret never appears in a request to another host
- [ ] An abandoned setup leaves the account as it was
- [ ] A recovery code works once

## What this does not protect against

A convincing fake login page can ask for the code and pass it on within seconds, and no amount of care on the server will notice. Passkeys close that gap, because the browser refuses to use them on the wrong domain. Where you can offer them, do, and keep authenticator codes for the people and devices that can't use them yet.

## References

- [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238), section 5.2, on accepting a code once
- [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html), on failed attempts and storing look-up secrets
- [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)

---

Found a mistake, or an eighth one? [Open an issue](https://github.com/ivmia/php-totp/issues). Maintained by [Ivmia Teknoloji](https://www.ivmia.com).
