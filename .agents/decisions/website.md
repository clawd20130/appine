# Static website (website) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: website"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024)

## Active

### D1: The homepage and English privacy policy ship as static files

- **What**: Maintain both HTML pages and the SVG favicon directly in website/dist, deploy that directory through Cloudflare Pages Direct Upload, and exempt the public contact address from email obfuscation.
- **Why**: The landing page and public policy need a stable location and a simple publishing process.
- **Tradeoffs**: Changes to the English-only policy, icon and production site require manual edits or deployment.
- **Watch out**: Reconcile the policy with Android behavior and release declarations, and check hosting logs, regional access and browser layouts.
- **Source**: 5b213f09

### D2: The privacy policy discloses `RECORD_AUDIO` and `ACCESS_LOCAL_NETWORK` alongside the microphone permission changes

- **What**: Update `website/dist/privacy.html` (effective date `2026-12-24`) to disclose on-device audio and microphone handling in section 2, document `ACCESS_LOCAL_NETWORK` and `RECORD_AUDIO` in section 5 while removing `microphone` from unrequested permissions, and add both user controls to section 8, clearing the policy-lag debt in `.agents/maps/website.md`.
- **Why**: Reconciling the privacy policy with the Android manifest's `RECORD_AUDIO` and `ACCESS_LOCAL_NETWORK` declarations as they land avoids deferring disclosure debt until release.
- **Tradeoffs**: Repository edits do not update the live site until manually deployed through Cloudflare Pages Direct Upload (`wrangler pages deploy`).
- **Watch out**: Production `https://appine.sh/privacy` lags until redeployed, and Play Console Data safety declarations still require pre-release review.
- **Source**: aeab115c
