// The xterm.js bundle for the in-browser terminal: tools/build-inline.mjs bundles this entry with
// esbuild into the page as an inert <script type="text/x-psnm-lazy">, and terminal.js evaluates it
// the first time a terminal opens - the ~300 KB of xterm costs nothing until then.
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { SearchAddon } from '@xterm/addon-search';
import { WebLinksAddon } from '@xterm/addon-web-links';
import { Unicode11Addon } from '@xterm/addon-unicode11';
import { WebglAddon } from '@xterm/addon-webgl';

window.PsnmXterm = { Terminal, FitAddon, SearchAddon, WebLinksAddon, Unicode11Addon, WebglAddon };
