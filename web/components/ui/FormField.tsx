import type {ReactNode} from 'react';
import {cn} from '@/lib/cn';

export interface FormFieldProps {
  id: string;
  label: ReactNode;
  required?: boolean;
  help?: ReactNode;
  unit?: ReactNode;
  error?: ReactNode;
  children: ReactNode;
  className?: string;
}

export function FormField({id, label, required, help, unit, error, children, className}: FormFieldProps) {
  const helpId = `${id}-help`;
  const errorId = `${id}-error`;
  return (
    <div className={cn('space-y-1', className)} data-testid={`form-field-${id}`}>
      <label htmlFor={id} className="flex items-center gap-1 text-xs font-medium text-muted">
        <span>{label}</span>
        {required ? <span aria-hidden="true" className="text-danger">*</span> : null}
        {unit ? <span className="font-mono text-[11px] text-muted">({unit})</span> : null}
      </label>
      {children}
      {help ? (
        <p id={helpId} className="text-xs text-muted">
          {help}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} role="alert" className="text-xs text-danger">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export default FormField;
