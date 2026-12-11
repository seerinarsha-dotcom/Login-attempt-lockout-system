
LOGIN ATTEMPT CONTROL SYSTEM
============================

A login system that locks an account for 5 minutes after 3 wrong passwords.
Written in Python 3 using only the standard library (nothing to install).


FILES
-----
login_system.py          The system: salted hashing, attempt counter, lock,
                         reset after success, and the attempt log.
test_login_system.py     13 unit tests. They use a fake clock, so nothing
                         waits 5 minutes.
test_results.txt         Output of the test run.
README.txt               This file.
README.md                The same information in Markdown, for GitHub.


RULES
-----
1. Passwords are stored only as salted hashes. Each user gets a random
   16-byte salt. The hash is PBKDF2-HMAC-SHA256 with 600,000 iterations.
   Passwords are never saved in memory records, logs, or messages.

2. Three wrong passwords lock the account for 5 minutes (300 seconds).
   The locked message says how many seconds are left.

3. A correct password is refused during the lock. The lock ends exactly
   300 seconds after it starts, and login works again at that moment.

4. A successful login resets the failure counter to zero.

5. An unknown username and a wrong password get the same response:
   "Invalid username or password." Unknown usernames also lock after
   3 failures and show the same lock message as real accounts, so the
   responses never reveal which usernames exist. Password checks compare
   digests with hmac.compare_digest.

6. Every attempt is logged to login_attempts.log, one line each, with a
   UTC timestamp, the username, and the result (success, failure, or
   locked). Passwords are never logged. If a password is typed into the
   username box, the log records <invalid-username> instead.

   Log line format:
   2026-12-11T07:40:00+00:00 user=alice result=failure note=lock-started


HOW TO RUN
----------
Requires Python 3.9 or later.

Run the tests (in the project folder):
    python -m unittest test_login_system -v

Try the interactive demo (uses throwaway passwords only, never a real one):
    python login_system.py


TEST RESULTS
------------
Last run: 13 tests, 13 passed, 0 failed. Run time 0.192 seconds.

  1.  Three wrong tries lock the account, with the lock message ........ PASS
  2.  Correct password is refused during the lock ....................... PASS
  3.  Lock message shows the correct time remaining ..................... PASS
  4.  Login works exactly at lock expiry (300 s) ........................ PASS
  5.  Login works 1 second after lock expiry ............................ PASS
  6.  Successful login resets the counter ............................... PASS
  7.  Counter starts fresh after a lock expires ......................... PASS
  8.  Unknown user and wrong password get identical responses ........... PASS
  9.  Unknown user locks the same way a real account does ............... PASS
  10. Passwords stored only as salted hashes (unique salts, no plaintext) PASS
  11. Log has one line per attempt, with no passwords .................. PASS
  12. Password typed in the username box is not logged raw ............. PASS
  13. A lock on one account does not affect another ..................... PASS


PRE-SUBMISSION CHECKS
---------------------
[x] Passwords are stored only as salted hashes (test 10).
[x] The lock really ends after 300 seconds (tests 4 and 5).
[x] Error messages do not reveal whether a username exists (tests 8 and 9).


KNOWN LIMITATIONS
-----------------
- Storage is in memory. Accounts and lock state reset when the program
  stops. A real system would use a database.
- Lockouts can be abused. Anyone who knows a username can lock that
  account by guessing wrong 3 times. Real systems add per-IP limits,
  CAPTCHA, or a password reset that unlocks the account.
- Lock state grows with every well-formed username tried. A production
  system would expire old entries.
- No limit across accounts. One attacker can try one password against
  many accounts. Per-IP throttling would address this.
- The interactive demo is for learning only, not production use.
