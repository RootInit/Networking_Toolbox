// The MapLibre GL bundle for the Map: tools/build-inline.mjs bundles this entry with esbuild into the
// page as an inert <script type="text/x-psnm-lazy">, and geo-map.js evaluates it the first time the Map
// opens. MapLibre's worker is a separate module (#psnm-maplibre-worker, embedded raw), started from a
// Blob URL so the single-file page needs nothing beside it.
import * as maplibregl from 'maplibre-gl';
import { Protocol } from 'pmtiles';
import { layers, namedFlavor } from '@protomaps/basemaps';

window.PsnmMapLibre = { maplibregl, Protocol, basemapLayers: layers, namedFlavor };
