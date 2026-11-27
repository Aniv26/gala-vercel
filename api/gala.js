import { createHash, timingSafeEqual } from 'node:crypto';
import { get, put, list } from '@vercel/blob';
import gala from '../lib/gala.js';

const routes = {admin:'/admin', rsvp:'/api/rsvp', excel:'/api/excel'};
const digest = value => createHash('sha256').update(value).digest();
const bucket = {
  async get(key) {
    const result = await get(key, {access:'private', useCache:false});
    if (!result) return null;
    if (result.statusCode !== 200) throw new Error('Unexpected Blob status');
    return new Response(result.stream);
  },
  async put(key, value) {
    await put(key, value, {
      access:'private', contentType:'application/json',
      addRandomSuffix:false, allowOverwrite:false
    });
  },
  async list({prefix,cursor}) {
    const page = await list({prefix,cursor});
    return {
      objects:page.blobs.map(blob => ({key:blob.pathname})),
      truncated:page.hasMore, cursor:page.cursor
    };
  }
};

export default { async fetch(request) {
  const url = new URL(request.url);
  const route = url.searchParams.get('route');
  const path = Object.hasOwn(routes, route) ? routes[route] : '/';
  const protectedPath = path === '/admin' || path === '/api/excel';
  const password = process.env.GALA_ADMIN_PASSWORD;
  const credential = request.headers.get('authorization') || '';
  const isOrganizer = Boolean(password && timingSafeEqual(
    digest(credential), digest('Basic '+Buffer.from('gala:'+password).toString('base64'))
  ));
  if (protectedPath && !isOrganizer) {
    return new Response(password ? 'Acceso privado de la organización.' : 'Acceso aún sin configurar.', {
      status:password ? 401 : 503,
      headers:{'Cache-Control':'no-store', ...(password ? {'WWW-Authenticate':'Basic realm="Cena de Gala", charset="UTF-8"'} : {})}
    });
  }
  return gala.fetch(new Request(new URL(path, url.origin), request), {BUCKET:bucket,isOrganizer});
}};
