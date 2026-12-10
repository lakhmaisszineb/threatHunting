import { useEffect, useState } from 'react';
import { Link, NavLink, useLocation } from 'react-router-dom';
import {
  Activity,
  Bell,
  ChevronDown,
  Database,
  FileSearch,
  Globe,
  Menu,
  Moon,
  Plus,
  Radio,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  UserCheck,
  X,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { KonanLogo } from '@/components/brand/KonanLogo';
import { Badge } from '@/components/ui/Badge';
import { useTheme } from '@/hooks/useTheme';
import { changeLanguage } from '@/i18n';
import { ALERTS_CHANGED, api } from '@/services/api';
import type { AlertRecord } from '@/types';

const NAV_LINKS = [
  { to: '/', labelKey: 'nav.overview', end: true, icon: ShieldCheck },
  { to: '/investigations', labelKey: 'nav.investigations', end: false, icon: FileSearch },
  { to: '/alerts', labelKey: 'nav.alerts', end: false, icon: ShieldAlert },
  { to: '/events', labelKey: 'nav.events', end: false, icon: Activity },
  { to: '/threat-intel', labelKey: 'nav.threat_intel', end: false, icon: Globe },
  { to: '/sources', labelKey: 'nav.sources', end: false, icon: Database },
  { to: '/monitoring', labelKey: 'nav.monitoring', end: false, icon: Radio },
  { to: '/settings', labelKey: 'nav.settings', end: false, icon: Settings },
] as const;

export function Navbar() {
  const { t, i18n } = useTranslation();
  const { theme, toggleTheme } = useTheme();
  const location = useLocation();

  const [mobileOpen, setMobileOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [apiVersion, setApiVersion] = useState<string>('');
  const [openAlerts, setOpenAlerts] = useState<AlertRecord[]>([]);
  const [openAlertCount, setOpenAlertCount] = useState(0);

  useEffect(() => {
    let active = true;
    const check = async () => {
      try {
        const [h, a, unread] = await Promise.all([
          api.getHealth(),
          // null en cas d'échec : on garde le dernier état connu au lieu d'afficher zéro
          api.getAlerts({ unread: true, limit: 5 }).catch(() => null),
          api.getUnreadAlertCount().catch(() => null),
        ]);
        if (!active) return;
        setApiOnline(h.status === 'ok');
        setApiVersion(h.version);
        if (a) setOpenAlerts(a.items);
        if (unread) setOpenAlertCount(unread.unread ?? unread.count ?? 0);
      } catch {
        if (!active) return;
        setApiOnline(false);
      }
    };
    const initTimer = window.setTimeout(check, 0);
    const interval = window.setInterval(check, 30000);
    window.addEventListener(ALERTS_CHANGED, check);
    return () => {
      window.removeEventListener(ALERTS_CHANGED, check);
      active = false;
      window.clearTimeout(initTimer);
      window.clearInterval(interval);
    };
  }, [location.pathname]);

  const lang = i18n.language.slice(0, 2) === 'fr' ? 'fr' : 'en';

  return (
    <header className="soc-nav sticky top-0 z-40">
      <div className="mx-auto flex h-16 max-w-[1440px] items-center justify-between gap-3 px-4 sm:px-6">
        <div className="flex items-center gap-6">
          <Link to="/" className="shrink-0 focus:outline-none" aria-label="KONAN Home">
            <KonanLogo compact showSubtitle={false} />
          </Link>

          <nav className="hidden items-center gap-1 xl:flex" aria-label="Primary navigation">
            {NAV_LINKS.map(({ to, labelKey, end }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                className={({ isActive }) =>
                  `rounded-lg px-2.5 py-1.5 text-[13px] font-medium whitespace-nowrap transition-colors ${
                    isActive
                      ? 'bg-konan-purple/12 text-konan-purple dark:bg-konan-purple/20 dark:text-konan-lavender'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--surface-subtle)] hover:text-[var(--text-primary)]'
                  }`
                }
              >
                {t(labelKey)}
              </NavLink>
            ))}
          </nav>
        </div>

        <div className="flex items-center gap-2">
          <Link
            to="/new"
            className="hidden items-center gap-1.5 rounded-lg bg-konan-purple px-3 py-1.5 text-xs font-semibold text-white shadow-sm transition-colors hover:bg-konan-purpleHover sm:inline-flex"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>{t('nav.hunt_cta')}</span>
          </Link>

          <span
            title={apiOnline ? `API v${apiVersion}` : t('nav.apiOffline')}
            className="hidden items-center gap-1.5 rounded-full border border-[var(--border-subtle)] bg-[var(--surface-subtle)] px-2.5 py-1 text-[11px] font-medium sm:inline-flex"
          >
            <span
              className={`h-2 w-2 rounded-full ${
                apiOnline === null
                  ? 'bg-slate-400'
                  : apiOnline
                    ? 'bg-emerald-500'
                    : 'bg-red-500'
              }`}
            />
            <span className="text-[var(--text-secondary)]">
              {apiOnline === null ? '...' : apiOnline ? t('nav.apiOnline') : t('nav.apiOffline')}
            </span>
          </span>

          {/* Open alerts notifications */}
          <div className="relative">
            <button
              type="button"
              onClick={() => {
                setNotifOpen((prev) => !prev);
                setProfileOpen(false);
              }}
              aria-label={t('nav.notifications')}
              className="relative rounded-lg p-2 text-[var(--text-secondary)] transition-colors hover:bg-[var(--surface-subtle)] hover:text-[var(--text-primary)]"
            >
              <Bell className="h-4 w-4" />
              {openAlertCount > 0 && (
                <span className="absolute right-1 top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-red-600 px-1 text-[10px] font-bold text-white">
                  {openAlertCount > 99 ? '99+' : openAlertCount}
                </span>
              )}
            </button>

            {notifOpen && (
              <div className="soc-card absolute right-0 mt-2 w-80 p-3 shadow-xl">
                <div className="mb-2 flex items-center justify-between border-b border-[var(--border-subtle)] pb-2">
                  <span className="text-xs font-semibold">{t('nav.openAlerts')} ({openAlertCount})</span>
                  <div className="flex items-center gap-2">
                    {openAlertCount > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          void api.markAllAlertsRead().then((result) => {
                            setOpenAlerts([]);
                            setOpenAlertCount(result.unread);
                          });
                        }}
                        className="text-[11px] font-medium text-konan-purple hover:underline"
                      >
                        {t('nav.markAllRead', 'Mark all as read')}
                      </button>
                    )}
                    <Link to="/alerts" onClick={() => setNotifOpen(false)} className="text-xs font-medium text-konan-purple hover:underline">
                      {t('nav.viewAll')}
                    </Link>
                  </div>
                </div>
                {openAlerts.length ? (
                  <div className="space-y-2">
                    {openAlerts.map((a) => (
                      <Link
                        key={a.id}
                        to={`/investigations/${a.investigation_id}`}
                        onClick={() => {
                          setNotifOpen(false);
                          void api.markAlertRead(a.id).then(() => {
                            setOpenAlerts((items) => items.filter((item) => item.id !== a.id));
                            setOpenAlertCount((count) => Math.max(0, count - 1));
                          });
                        }}
                        className="block rounded-lg p-2 text-xs transition-colors hover:bg-[var(--surface-subtle)]"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate font-medium text-[var(--text-primary)]">
                            {a.rule ?? a.behavior ?? 'alert'}
                          </span>
                          <Badge
                            variant={
                              (['critical', 'high', 'medium', 'low'].includes(a.severity)
                                ? a.severity
                                : 'default') as 'default'
                            }
                          >
                            {a.severity}
                          </Badge>
                        </div>
                        <p className="mt-0.5 truncate text-[var(--text-muted)]">
                          {a.src_ip ?? '—'} {a.description ? `· ${a.description}` : ''}
                        </p>
                      </Link>
                    ))}
                  </div>
                ) : (
                  <p className="py-4 text-center text-xs text-[var(--text-muted)]">{t('nav.noOpenAlerts')}</p>
                )}
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => changeLanguage(lang === 'en' ? 'fr' : 'en')}
            className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1.5 text-xs font-semibold text-[var(--text-secondary)] transition-colors hover:bg-[var(--surface-subtle)]"
            aria-label={t('settings.language')}
          >
            <Globe className="h-3.5 w-3.5" />
            <span className="uppercase">{lang}</span>
          </button>

          <button
            type="button"
            onClick={toggleTheme}
            aria-label={t('settings.theme')}
            className="rounded-lg border border-[var(--border-subtle)] p-1.5 text-[var(--text-secondary)] transition-colors hover:bg-[var(--surface-subtle)] hover:text-[var(--text-primary)]"
          >
            {theme === 'light' ? <Moon className="h-4 w-4" /> : <Sun className="h-4 w-4" />}
          </button>

          {/* Simple Analyst Identity Menu (Single-User MVP) */}
          <div className="relative hidden sm:block">
            <button
              type="button"
              onClick={() => {
                setProfileOpen((prev) => !prev);
                setNotifOpen(false);
              }}
              className="flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-subtle)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:border-konan-purple/40"
            >
              <UserCheck className="h-3.5 w-3.5 text-konan-purple" />
              <span>{t('nav.analyst')}</span>
              <ChevronDown className="h-3 w-3 text-[var(--text-muted)]" />
            </button>

            {profileOpen && (
              <div className="soc-card absolute right-0 mt-2 w-56 p-3 shadow-xl">
                <p className="text-xs font-semibold text-[var(--text-primary)]">{t('nav.analystTitle')}</p>
                <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">{t('nav.localWorkspace')}</p>
                <div className="mt-3 space-y-1 border-t border-[var(--border-subtle)] pt-2">
                  <Link
                    to="/new"
                    onClick={() => setProfileOpen(false)}
                    className="block rounded-md px-2 py-1.5 text-xs text-[var(--text-secondary)] hover:bg-[var(--surface-subtle)]"
                  >
                    {t('nav.new_investigation')}
                  </Link>
                  <Link
                    to="/settings"
                    onClick={() => setProfileOpen(false)}
                    className="block rounded-md px-2 py-1.5 text-xs text-[var(--text-secondary)] hover:bg-[var(--surface-subtle)]"
                  >
                    {t('nav.settings')}
                  </Link>
                </div>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => setMobileOpen((prev) => !prev)}
            className="rounded-lg p-2 text-[var(--text-secondary)] hover:bg-[var(--surface-subtle)] xl:hidden"
            aria-label="Toggle navigation menu"
          >
            {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
        </div>
      </div>

      {mobileOpen && (
        <nav className="border-t border-[var(--border-subtle)] bg-[var(--surface-card)] px-4 py-3 xl:hidden" aria-label="Mobile navigation">
          <div className="grid gap-1 sm:grid-cols-2">
            {NAV_LINKS.map(({ to, labelKey, end, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium ${
                    isActive
                      ? 'bg-konan-purple/12 text-konan-purple dark:bg-konan-purple/20 dark:text-konan-lavender'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--surface-subtle)]'
                  }`
                }
              >
                <Icon className="h-4 w-4" />
                <span>{t(labelKey)}</span>
              </NavLink>
            ))}
            <Link
              to="/new"
              onClick={() => setMobileOpen(false)}
              className="flex items-center gap-2.5 rounded-lg bg-konan-purple px-3 py-2 text-sm font-semibold text-white sm:hidden"
            >
              <Plus className="h-4 w-4" />
              <span>{t('nav.new_investigation')}</span>
            </Link>
          </div>
        </nav>
      )}
    </header>
  );
}
