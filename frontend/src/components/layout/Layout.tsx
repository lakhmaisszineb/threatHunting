import { Outlet } from 'react-router-dom';
import { Navbar } from './Navbar';

export function Layout() {
  return (
    <div className="min-h-screen bg-[var(--surface-page)] text-[var(--text-primary)] transition-colors duration-200">
      <Navbar />
      <main className="mx-auto max-w-[1440px] px-4 py-6 sm:px-6 lg:px-8 animate-slide-in">
        <Outlet />
      </main>
    </div>
  );
}
