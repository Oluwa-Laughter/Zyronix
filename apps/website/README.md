# Public website

The public protocol site uses the approved Black, Prussian Blue, Orange, Alabaster Grey and White palette. It uses a typographic identity until the selected original logo asset is provided to the repository. No generated replacement is included.

From the root: npm ci; npm run site:build; npm run site

The combined build includes the real Testnet explorer under dist/site/explorer. The public site itself is dependency-free HTML, CSS and JavaScript and can be built alone using node apps/website/build.mjs. The combined site needs the pinned Stellar SDK and esbuild. Serve dist/site from a static web server. It contains no secrets and no simulated adoption statistics.

Source checks: node --test apps/website/site.test.mjs. These checks are not a substitute for a browser accessibility and visual review.
