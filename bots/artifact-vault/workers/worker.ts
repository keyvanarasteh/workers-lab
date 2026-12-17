import { createWorker } from '@workers-lab/engine';
import module, { handleDownloadRequest } from './module';

const worker = createWorker([module]);

export default {
  async fetch(request: Request, env: any, ctx: any) {
    const downloadRes = await handleDownloadRequest(request, env);
    if (downloadRes) return downloadRes;
   return worker.fetch!(request as Request<unknown, IncomingRequestCfProperties<unknown>>, env, ctx);

  },
  scheduled: worker.scheduled,
  queue: worker.queue,
};
