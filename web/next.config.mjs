import createNextIntlPlugin from 'next-intl/plugin';

const withNextIntl = createNextIntlPlugin('./i18n/request.ts');

// When PWNIX_API_PROXY is set we are in the host/docker dev loop: run a normal
// Next dev server (NOT a static export) so rewrites and redirects work — proxy
// /api to the dockerized Go API (rtd) so there is no CORS, and redirect bare /
// to the default locale (there is no middleware). The production build keeps
// `output: 'export'` (served by rtd), which disables rewrites/redirects.
const apiProxy = process.env.PWNIX_API_PROXY;

export default withNextIntl(
  apiProxy
    ? {
        async rewrites() {
          return [{source: '/api/:path*', destination: `${apiProxy}/api/:path*`}];
        },
        async redirects() {
          return [{source: '/', destination: '/en', permanent: false}];
        },
      }
    : {output: 'export'},
);
