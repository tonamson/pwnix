// Pure helpers for the operator trust promotion form on the distiller
// dossier. Kept in plain ESM so Node tests can exercise the same trim and
// Unicode code-point bounds the Go service applies to the promotion note.

export const DISTILL_PROMOTE_NOTE_MIN = 10;
export const DISTILL_PROMOTE_NOTE_MAX = 500;

export function normalizeDistillPromoteNote(value) {
  return typeof value === 'string' ? value.trim() : '';
}

export function distillPromoteNoteLength(value) {
  return Array.from(normalizeDistillPromoteNote(value)).length;
}

export function distillPromoteNoteError(value) {
  const length = distillPromoteNoteLength(value);
  return length < DISTILL_PROMOTE_NOTE_MIN || length > DISTILL_PROMOTE_NOTE_MAX
    ? 'distiller.promoteNoteInvalid'
    : '';
}
