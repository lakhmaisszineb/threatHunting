import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  variant?: 'default' | 'critical' | 'high' | 'medium' | 'low' | 'success';
}

export function Badge({ className, variant = 'default', children, ...props }: BadgeProps) {
  const variants = {
    default: 'bg-gray-100 text-gray-700 dark:bg-gray-800 dark:text-gray-300 border-gray-200 dark:border-gray-700',
    critical: 'bg-konan-red/10 text-konan-red border-konan-red/20',
    high: 'bg-konan-orange/10 text-konan-orange border-konan-orange/20',
    medium: 'bg-konan-yellow/10 text-konan-yellow border-konan-yellow/20',
    low: 'bg-konan-lime/10 text-konan-lime border-konan-lime/20',
    success: 'bg-konan-lime/10 text-konan-lime border-konan-lime/20',
  };

  return (
    <span
      className={cn(
        'inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border',
        variants[variant],
        className
      )}
      {...props}
    >
      {children}
    </span>
  );
}