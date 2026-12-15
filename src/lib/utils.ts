import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatCountdown(expiry: string, now: number): string {
  const remaining = Math.max(0, new Date(expiry).getTime() - now);
  const totalSeconds = Math.floor(remaining / 1000);
  const m = Math.floor(totalSeconds / 60);
  const s = totalSeconds % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export const numberFormat = new Intl.NumberFormat('en-US');
