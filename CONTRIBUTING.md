# Contributing to CloudReview

Thank you for wanting to help. Please read this page before you open a pull request, because sending a contribution means you agree to the terms below.

## Contributor licence agreement

CloudReview is owned by eye-of-rah88 (the owner) and published under the PolyForm Noncommercial License 1.0.0. The owner may also offer it under other licences, including paid commercial licences. To make that possible, every contribution has to come with the rights below.

When you send a contribution (code, documentation, check packs or anything else) by pull request, patch or any other means, you agree that

1. you keep the copyright in your contribution
2. you grant the owner a perpetual, worldwide, non exclusive, royalty free and irrevocable licence to use, copy, change, publish, distribute, sublicense and sell your contribution, and to license it to others under any terms, including commercial terms and terms other than the PolyForm Noncommercial License
3. you grant the owner and every recipient of CloudReview a licence under any patent you hold that your contribution would otherwise infringe, on the same terms
4. the contribution is your own original work, or you have the right to submit it on these terms, and if your employer has rights in it they have agreed to this
5. you are not expected to provide support, and your contribution is given as is, without warranty

If you cannot agree to all of this, please do not send the contribution.

To confirm your agreement, add this line to each commit message, using your own name and email address.

```
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` adds it for you.

## How to contribute

1. Open an issue first for anything larger than a small fix, so the change can be agreed before you spend time on it.
2. Keep every change read only. A check must declare each API call it makes, and only Get, List or Describe calls are accepted for AWS, and only GET requests for Azure and Microsoft Graph.
3. Run `python -m cloudreview docs` after changing checks, then `python -m pytest -q`. Both must succeed. A new or changed check needs a pass case and a fail case in `tests/checks` (see `tests/checks/README.md`).
4. Use UK English in documentation and messages.
