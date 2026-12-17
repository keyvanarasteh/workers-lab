// Optional single-file build for the Cloudflare editor. Only public assets are embedded.
// Run "node dashboard.mjs" from this directory. Never bundle credentials or .dev.vars.
import { build } from 'esbuild';
import { readFileSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';

const types = { 'index.html':'text/html', 'app.css':'text/css', 'app.js':'application/javascript' };
const files = Object.fromEntries(Object.entries(types).map(([name,type])=>
  [name, [type,readFileSync('../tgcloud/app/'+name,'utf8')]]));
const source = `
  import worker from './worker.ts';
  const assets=${JSON.stringify(files)};
  function bindings(req,env){
    const vars=env.KA_CONFIG ? JSON.parse(env.KA_CONFIG) : {};
    return {
      ...env, DB:env.DB,
      PUBLIC_URL:req ? new URL(req.url).origin : '',
      BOT_USERNAME:'myo062_karar_atolyesi_bot',
      MENU_BUTTON_TEXT:'Atölye',
      ACCESS_TEAM_DOMAIN:'', ACCESS_AUD:'',
      ADMIN_CHAT_IDS:vars.ADMIN_CHAT_IDS || '',
      TELEGRAM_BOT_TOKEN:vars.TELEGRAM_BOT_TOKEN || '',
      TELEGRAM_WEBHOOK_SECRET:vars.TELEGRAM_WEBHOOK_SECRET || '',
      ADMIN_TOKEN:vars.ADMIN_TOKEN || '',
      ASSETS:{async fetch(request){
        const path=new URL(request.url).pathname.slice(1)||'index.html';
        if (!Object.hasOwn(assets,path)) return new Response('Not found',{status:404});
        const [type,body]=assets[path];
        return new Response(body,{headers:{'Content-Type':type+'; charset=utf-8'}});
      }}
    };
  }
  export default {
    fetch(req,env,ctx){
      const url=new URL(req.url);
      if(url.hostname!=='workers-lab-karar-atolyesi.ninisko.workers.dev') return new Response('Not found',{status:404});
      if(url.pathname.startsWith('/tg/api/')&&!env.KA_CONFIG) return new Response('Unavailable',{status:503});
      return worker.fetch(req,bindings(req,env),ctx);
    },
    scheduled(controller,env,ctx){return worker.scheduled(controller,bindings(null,env),ctx);}
  };
`;
mkdirSync('.wrangler',{recursive:true});
await build({ stdin:{contents:source,resolveDir:resolve('.'),loader:'js'}, outfile:'.wrangler/dashboard.mjs',
  platform:'browser',target:'es2022',format:'esm',bundle:true,minify:true,charset:'utf8',legalComments:'none' });
