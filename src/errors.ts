export class AppError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly details: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = 'AppError';
  }
}

export function errorPayload(error: unknown): { error: { code: string; message: string; [key: string]: unknown } } {
  if (error instanceof AppError) return { error: { code: error.code, message: error.message, ...error.details } };
  return { error: { code: 'INTERNAL_ERROR', message: 'The OSV.dev request failed unexpectedly.' } };
}

export function abortError(signal: AbortSignal): AppError {
  if (signal.reason instanceof AppError) return signal.reason;
  return new AppError('CANCELLED', 'The OSV.dev operation was cancelled.');
}
