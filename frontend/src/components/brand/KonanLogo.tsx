import { useId } from 'react';

interface KonanMarkProps {
  className?: string;
}

export function KonanMark({ className = 'h-9 w-9' }: KonanMarkProps) {
  const uid = useId().replace(/:/g, '');
  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={`${uid}-ring`} x1="8" y1="8" x2="48" y2="48" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#9B7DF2" />
          <stop offset="55%" stopColor="#7653C7" />
          <stop offset="100%" stopColor="#4A2D91" />
        </linearGradient>
        <linearGradient id={`${uid}-lens`} x1="14" y1="12" x2="42" y2="42" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.28" />
          <stop offset="100%" stopColor="#7653C7" stopOpacity="0.16" />
        </linearGradient>
        <linearGradient id={`${uid}-shield`} x1="20" y1="17" x2="36" y2="39" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0EA5E9" />
          <stop offset="100%" stopColor="#6D48C5" />
        </linearGradient>
        <linearGradient id={`${uid}-handle`} x1="40" y1="40" x2="58" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#6442B4" />
          <stop offset="100%" stopColor="#2F1C5E" />
        </linearGradient>
      </defs>
      <circle cx="28" cy="29.5" r="19" fill="#1E1438" fillOpacity="0.16" />
      <path d="M40.5 40.5L54.5 54.5" stroke={`url(#${uid}-handle)`} strokeWidth="8" strokeLinecap="round" />
      <path d="M41.5 39.5L53.5 51.5" stroke="#C4B5FD" strokeOpacity="0.45" strokeWidth="2" strokeLinecap="round" />
      <circle cx="27" cy="27" r="16.5" fill={`url(#${uid}-lens)`} />
      <circle cx="27" cy="27" r="17.5" stroke={`url(#${uid}-ring)`} strokeWidth="5.5" />
      <path d="M15 18C17.8 14 22.2 12 27 12" stroke="#FFFFFF" strokeOpacity="0.65" strokeWidth="2" strokeLinecap="round" />
      <path
        d="M27 16.5L35 19.8V26.4C35 31.3 31.6 35.6 27 37.3C22.4 35.6 19 31.3 19 26.4V19.8L27 16.5Z"
        fill={`url(#${uid}-shield)`}
      />
      <path
        d="M27 17.8L33.5 20.5V26.3C33.5 30.3 30.8 33.9 27 35.4V17.8Z"
        fill="#FFFFFF"
        fillOpacity="0.18"
      />
      <circle cx="27" cy="26.5" r="2.2" fill="#FFFFFF" />
    </svg>
  );
}

interface KonanLogoProps {
  showSubtitle?: boolean;
  compact?: boolean;
}

/**
 * Wordmark KONAN où la lettre O est remplacée par une loupe 3D intégrant un bouclier cyber.
 */
export function KonanLogo({ showSubtitle = true, compact = false }: KonanLogoProps) {
  return (
    <div className="inline-flex items-center gap-2.5 select-none">
      <div className="flex flex-col leading-none">
        <div className={`inline-flex items-center font-extrabold tracking-[0.06em] ${compact ? 'text-lg' : 'text-xl'}`}>
          <span className="text-[var(--text-primary)]">K</span>
          <span className={`relative inline-flex items-center justify-center ${compact ? 'mx-0.5 h-6 w-6' : 'mx-0.5 h-7 w-7'} translate-y-[1px]`}>
            <KonanMark className="h-full w-full drop-shadow-sm" />
          </span>
          <span className="text-[var(--text-primary)]">NAN</span>
        </div>
        {showSubtitle && (
          <span className="mt-0.5 text-[9px] font-semibold tracking-[0.16em] text-[var(--text-muted)] uppercase">
            Intelligent Network Threat Hunting
          </span>
        )}
      </div>
    </div>
  );
}
