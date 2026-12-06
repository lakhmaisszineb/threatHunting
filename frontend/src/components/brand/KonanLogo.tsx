import logoUrl from '../../../logo.jpg';

interface KonanMarkProps {
  className?: string;
}

export function KonanMark({ className = 'h-9 w-9' }: KonanMarkProps) {
  return (
    <img
      src={logoUrl}
      alt=""
      aria-hidden="true"
      className={`${className} shrink-0 rounded-full border border-white/70 object-cover shadow-sm ring-1 ring-black/10`}
      style={{ borderRadius: '50%' }}
    />
  );
}

interface KonanLogoProps {
  showSubtitle?: boolean;
  compact?: boolean;
}

export function KonanLogo({ showSubtitle = true, compact = false }: KonanLogoProps) {
  return (
    <div className="inline-flex items-center gap-2.5 select-none">
      <KonanMark className={compact ? 'h-9 w-9' : 'h-10 w-10'} />
      <div className="flex flex-col leading-none">
        <span className={`font-extrabold tracking-[0.08em] text-[var(--text-primary)] ${compact ? 'text-lg' : 'text-xl'}`}>
          KONAN
        </span>
        {showSubtitle && (
          <span className="mt-1 text-[9px] font-semibold tracking-[0.16em] text-[var(--text-muted)] uppercase">
            Intelligent Network Threat Hunting
          </span>
        )}
      </div>
    </div>
  );
}
