// geo-map.js: the parts of the MapLibre facade that are plain math (no GL): the projection the rest of
// the map code relies on (Leaflet's EPSG:3857 at 256 px x 2^zoom), the chart-mode graticule, and the
// fitBounds padding options.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const G = require('../geo-map.js');

const near = (a, b, eps, msg) => assert.ok(Math.abs(a - b) <= eps, `${msg}: ${a} vs ${b}`);

test('project: zoom 0 is one 256 px world tile, (0,0) at its centre, north up', () => {
    const c = G._project(G.latLng(0, 0), 0);
    near(c.x, 128, 1e-9, 'x'); near(c.y, 128, 1e-9, 'y');
    const ne = G._project(G.latLng(85.0511287798, 180), 0);
    near(ne.x, 256, 1e-6, 'east edge'); near(ne.y, 0, 1e-3, 'north edge');
    assert.ok(G._project(G.latLng(10, 0), 0).y < 128, 'north is up (smaller y)');
});

test('project: each zoom doubles the pixels, and unproject inverts it', () => {
    const ll = G.latLng(37.4275, -122.1625);
    const a = G._project(ll, 17), b = G._project(ll, 18);
    near(b.x, a.x * 2, 1e-6, 'x doubles'); near(b.y, a.y * 2, 1e-6, 'y doubles');
    const back = G._unproject(a, 17);
    near(back.lat, ll.lat, 1e-9, 'lat'); near(back.lng, ll.lng, 1e-9, 'lng');
});

test('the facade zoom is MapLibre zoom + 1 (512 px tiles there, 256 px here)', () => {
    assert.equal(G.ZOOM_OFFSET, 1);
});

test('graticule: about 6-12 lines a side at any zoom, every fifth major, none outside the view', () => {
    for (const [w, s, e, n] of [[-180, -80, 180, 80], [-122.2, 37.4, -122.1, 37.45], [-122.165, 37.426, -122.16, 37.429]]) {
        const fc = G._graticule(G.latLngBounds([s, w], [n, e]), 10);
        const vertical = fc.features.filter((f) => f.geometry.coordinates[0][0] === f.geometry.coordinates[1][0]);
        assert.ok(vertical.length >= 6 && vertical.length <= 13, `${vertical.length} vertical lines for ${w}..${e}`);
        for (const f of fc.features) {
            for (const [x, y] of f.geometry.coordinates) assert.ok(x >= w - 1e-9 && x <= e + 1e-9 && y >= s - 1e-9 && y <= n + 1e-9);
            assert.ok(f.properties.major === 0 || f.properties.major === 1);
        }
        assert.ok(fc.features.some((f) => f.properties.major === 1) || vertical.length < 5);
    }
});

test('graticule: never past the Mercator latitude limit, and capped in size', () => {
    const fc = G._graticule(G.latLngBounds([-90, -180], [90, 180]), 0);
    for (const f of fc.features) for (const [, y] of f.geometry.coordinates) assert.ok(Math.abs(y) <= 85.06);
    assert.ok(fc.features.length <= 800);
});

test('fitPadding: padding applies to every side; paddingTopLeft / paddingBottomRight override it', () => {
    assert.deepEqual(G._fitPadding({}), { top: 0, left: 0, bottom: 0, right: 0 });
    assert.deepEqual(G._fitPadding({ padding: [20, 30] }), { top: 30, left: 20, bottom: 30, right: 20 });
    assert.deepEqual(G._fitPadding({ padding: [5, 5], paddingTopLeft: [40, 60] }), { top: 60, left: 40, bottom: 5, right: 5 });
    assert.deepEqual(G._fitPadding({ paddingBottomRight: G.point(7, 9) }), { top: 0, left: 0, bottom: 9, right: 7 });
});

test('LatLngBounds: extend, centre and corners as Leaflet gives them', () => {
    const b = G.latLngBounds([[37.42, -122.17], [37.43, -122.15]]);
    b.extend(G.latLng(37.44, -122.16));
    near(b.getNorth(), 37.44, 1e-12, 'north'); near(b.getWest(), -122.17, 1e-12, 'west');
    const c = b.getCenter();
    near(c.lat, 37.43, 1e-12, 'centre lat'); near(c.lng, -122.16, 1e-12, 'centre lng');
    assert.ok(G.latLng(37.4, -122.1).equals(G.latLng(37.4, -122.1)));
});
