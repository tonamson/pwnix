import {extendTailwindMerge} from 'tailwind-merge';

// Register custom design-token utilities (globals.css: --radius-card ->
// rounded-card) so tailwind-merge groups them with their standard peers.
const twMerge = extendTailwindMerge({
  extend: {
    theme: {
      radius: ['card'],
    },
  },
});

function flatten(values, out) {
  for (const value of values) {
    if (Array.isArray(value)) {
      flatten(value, out);
    } else if (value) {
      out.push(String(value));
    }
  }
}

// Join className values (strings, numbers, nested arrays; falsey ignored) and
// resolve Tailwind utility conflicts so caller classNames win.
export function cn(...values) {
  const classes = [];
  flatten(values, classes);
  return twMerge(classes.join(' '));
}
