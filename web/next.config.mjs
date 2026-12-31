import createNextIntlPlugin from 'next-intl/plugin';

const withNextIntl = createNextIntlPlugin('./i18n/request.ts');

// Dev-only: proxy /api to the dockerized Go server (rtd) so `next dev` can talk
// to the backend same-origin (no CORS; the backend sets none). Ignored by the
// static export build (`output: 'export'`), where rtd serves the UI itself.
const apiProxy = process.env.PWNIX_API_PROXY;

export default withNextIntl({
  output: 'export',
  ...(apiProxy
    ? {
        async rewrites() {
          return [{source: '/api/:path*', destination: `${apiProxy}/api/:path*`}];
        },
      }
    : {}),
});
