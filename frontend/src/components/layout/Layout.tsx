import { Outlet } from 'react-router-dom';
import { Sidebar } from './Sidebar';
import { TopNav } from './TopNav';

export function Layout() {
  return (
    <div className="min-h-screen bg-gray-50 dark:bg-konan-darkBg transition-colors duration-300">
      <Sidebar />
      <TopNav />
      <main className="min-h-screen pb-20 pt-16 md:ml-64 md:pb-0">
        <div className="mx-auto max-w-7xl p-4 sm:p-6 lg:p-8 animate-slide-in">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
