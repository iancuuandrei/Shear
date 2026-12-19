import React from 'react';
import ReactDOM from 'react-dom/client';
import { flushSync } from 'react-dom';
import '../styles/theme.css';
import Repair from './Repair.js';

// Start the initial review worker before the parser consumes the embedded WASM.
// The worker can analyze the example while the rest of the file is still loading.
const root = ReactDOM.createRoot(document.getElementById('root')!);
flushSync(() => root.render(<Repair standalone/>));
