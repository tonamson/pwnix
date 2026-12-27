'use client';

import {forwardRef, type InputHTMLAttributes, type SelectHTMLAttributes, type TextareaHTMLAttributes} from 'react';
import {cn} from '@/lib/cn';

const FIELD_BASE =
  'w-full rounded-none border border-border bg-bg hover:border-muted focus-visible:border-primary px-3 text-sm text-text placeholder:text-muted ' +
  'transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ' +
  'disabled:cursor-not-allowed disabled:opacity-50 aria-[invalid=true]:border-danger';

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(
  function Input({className, type = 'text', ...rest}, ref) {
    return <input ref={ref} type={type} className={cn(FIELD_BASE, 'h-10', className)} {...rest} />;
  },
);

export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(
  function Select({className, children, ...rest}, ref) {
    return (
      <select ref={ref} className={cn(FIELD_BASE, 'h-10 pr-8', className)} {...rest}>
        {children}
      </select>
    );
  },
);

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(
  function Textarea({className, ...rest}, ref) {
    return (
      <textarea ref={ref} className={cn(FIELD_BASE, 'min-h-24 py-2', className)} {...rest} />
    );
  },
);

export default Input;
