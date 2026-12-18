import React, { Suspense, useEffect, useState } from 'react';
import ReactDOM from 'react-dom/client';
import './styles/theme.css';
import { Landing } from './landing/Landing.js';

/** The workbench loads on demand, so the landing page never pays for it. */
const Workbench = React.lazy(() => import('./App.js').then((m) => ({ default: m.App })));
const Repair = React.lazy(() => import('./repair/Repair.js'));

/** `#/app` opens the workbench; `?demo=1` (linked from the README) still opens it straight into the guided demo. */
function route() {
  if (window.location.hash === '#/repair') return 'repair';
  const q = new URLSearchParams(window.location.search);
  return window.location.hash.startsWith('#/app') || q.has('demo') || q.has('app') ? 'workbench' : 'home';
}

const Root: React.FC = () => {
  const [page, setPage] = useState(route);
  useEffect(() => {
    const sync = () => {
      setPage(route());
      window.scrollTo(0, 0);
    };
    window.addEventListener('hashchange', sync);
    return () => window.removeEventListener('hashchange', sync);
  }, []);
  return page !== 'home' ? (
    <Suspense fallback={<div className="boot" style={{ height: '100vh' }} />}>
      {page === 'repair' ? <Repair /> : <Workbench />}
    </Suspense>
  ) : (
    <Landing />
  );
};

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <Root />
  </React.StrictMode>
);
