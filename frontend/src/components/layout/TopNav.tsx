import { useTranslation } from 'react-i18next';
import { Moon, Sun, Globe } from 'lucide-react';
import { useTheme } from '@/hooks/useTheme';
import { changeLanguage } from '@/i18n';

export function TopNav() {
  const { t, i18n } = useTranslation();
  const { theme, toggleTheme } = useTheme();

  return (
    <header className="fixed left-0 right-0 top-0 z-10 flex h-16 items-center justify-between border-b border-gray-200 glass px-4 transition-colors duration-300 dark:border-gray-800 md:left-64 md:px-8">
      <h2 className="truncate text-sm font-semibold text-konan-dark dark:text-white md:text-lg">{t('app.subtitle')}</h2>
      
      <div className="flex items-center space-x-3">
        <button
          onClick={() => changeLanguage(i18n.language === 'en' ? 'fr' : 'en')}
          className="flex items-center space-x-2 px-3 py-1.5 rounded-lg text-sm font-medium text-gray-600 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors"
        >
          <Globe className="w-4 h-4" />
          <span className="uppercase">{i18n.language}</span>
        </button>

        <button
          onClick={toggleTheme}
          className="p-2 rounded-lg text-gray-500 hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors"
          aria-label="Toggle theme"
        >
          {theme === 'light' ? <Moon className="w-5 h-5" /> : <Sun className="w-5 h-5" />}
        </button>

        <div className="w-8 h-8 rounded-full bg-konan-lavender/30 border border-konan-lavender flex items-center justify-center text-konan-purple font-semibold text-sm">
          SA
        </div>
      </div>
    </header>
  );
}
