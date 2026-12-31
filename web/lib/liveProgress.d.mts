export type WorkerLine = {
  role: string;
  label: string;
  status: string;
  context: string;
};

export function workerLines(workers: unknown): WorkerLine[];
