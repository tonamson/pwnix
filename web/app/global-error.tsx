'use client';

import './globals.css';

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & {digest?: string};
  reset: () => void;
}) {
  return (
    <html lang="en" data-theme="dark">
      <body className="min-h-screen bg-bg text-text antialiased">
        <div className="rt-screen">
          <div className="rt-code" data-text="FATAL" aria-hidden="true">
            FATAL
          </div>
          <div
            role="alert"
            className="rt-panel w-full max-w-lg rounded-none border border-danger/40 bg-danger/10 px-5 py-4 text-left text-xs"
          >
            <div className="text-sm font-semibold text-danger">
              Critical failure
            </div>
            <pre className="mt-3 overflow-x-auto rounded-none border border-border bg-bg/60 p-3 text-[11px] text-muted">
              <span className="text-danger">stderr&gt;</span>{' '}
              {error.message || 'unknown fault'}
              {error.digest ? `\ndigest> ${error.digest}` : ''}
              <span className="rt-caret">_</span>
            </pre>
          </div>
          <button
            type="button"
            onClick={reset}
            className="h-10 rounded-none border border-transparent bg-danger px-4 text-sm text-danger-foreground hover:brightness-110"
          >
            Retry
          </button>
        </div>
      </body>
    </html>
  );
}
