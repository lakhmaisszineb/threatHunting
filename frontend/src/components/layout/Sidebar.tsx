import { useTranslation } from 'react-i18next';
import { NavLink } from 'react-router-dom';
import { Shield, Search, FileText, Globe, Settings, Database, Activity, ShieldAlert } from 'lucide-react';

const navItems = [
  { icon: Shield, labelKey: 'nav.overview', path: '/' },
  { icon: Database, labelKey: 'nav.sources', path: '/sources' },
  { icon: Activity, labelKey: 'nav.events', path: '/events' },
  { icon: ShieldAlert, labelKey: 'nav.alerts', path: '/alerts' },
  { icon: Search, labelKey: 'nav.new_investigation', path: '/new' },
  { icon: FileText, labelKey: 'nav.investigations', path: '/investigations' },
  { icon: Globe, labelKey: 'nav.threat_intel', path: '/threat-intel' },
  { icon: Settings, labelKey: 'nav.settings', path: '/settings' },
];

export function Sidebar() {
  const { t } = useTranslation();
  return (
    <aside className="fixed inset-x-0 bottom-0 z-30 flex border-t border-gray-200 bg-white dark:border-gray-800 dark:bg-[#1A1625] md:inset-y-0 md:right-auto md:w-64 md:flex-col md:border-r md:border-t-0">
      <div className="hidden h-16 items-center border-b border-gray-100 px-5 dark:border-gray-800 md:flex">
        <div className="mr-3 flex h-8 w-8 items-center justify-center rounded-lg bg-konan-purple text-white">
          <Shield className="h-5 w-5" />
        </div>
        <div>
          <h1 className="font-bold tracking-tight">{t('app.name')}</h1>
          <p className="text-[10px] text-gray-500">{t('app.subtitle')}</p>
        </div>
      </div>
      <nav className="flex w-full justify-around p-1 md:flex-1 md:flex-col md:justify-start md:space-y-1 md:overflow-y-auto md:px-3 md:py-6">
        {navItems.map(({ icon: Icon, labelKey, path }) => (
          <NavLink
            end={path === '/'}
            key={path}
            to={path}
            className={({ isActive }) =>
              `flex min-w-0 flex-1 flex-col items-center gap-1 rounded-lg px-1 py-2 text-[10px] font-medium md:flex-row md:gap-3 md:px-3 md:py-2.5 md:text-sm ${
                isActive
                  ? 'bg-konan-purple/10 text-konan-purple dark:bg-konan-purple/20'
                  : 'text-gray-500 hover:bg-gray-100 dark:hover:bg-gray-800'
              }`
            }
          >
            <Icon className="h-5 w-5 shrink-0" />
            <span className="truncate">{t(labelKey)}</span>
          </NavLink>
        ))}
      </nav>
    </aside>
  );
}
