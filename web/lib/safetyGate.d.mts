export function canRunActions(engagement: {status?: string} | null | undefined): boolean;
export function isLab(engagement: {environment?: string} | null | undefined): boolean;
export function isStoppable(status: string): boolean;
export function activeRun<T extends {status: string}>(runs: T[] | null | undefined): T | null;
