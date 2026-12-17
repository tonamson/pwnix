export type ClassValue = string | number | false | null | undefined;

// Minimal className join helper: drops falsy values and joins the rest.
export function cn(...values: ClassValue[]): string {
  return values.filter((value): value is string | number => Boolean(value)).join(' ');
}
