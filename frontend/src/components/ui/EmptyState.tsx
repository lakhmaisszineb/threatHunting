import type { LucideIcon } from 'lucide-react';

interface EmptyStateProps {
  icon: LucideIcon;
  title: string;
  description?: string;
  action?: React.ReactNode;
}

export function EmptyState({ icon: Icon, title, description, action }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center py-10 text-center">
      <span className="mb-3 rounded-xl bg-konan-purple/10 p-3 text-konan-purple">
        <Icon className="h-6 w-6" />
      </span>
      <p className="text-sm font-medium text-[var(--text-primary)]">{title}</p>
      {description && <p className="mt-1 max-w-md text-xs text-[var(--text-muted)]">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
