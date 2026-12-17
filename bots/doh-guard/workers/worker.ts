import { createWorker } from '@workers-lab/engine';
import dohGuard from './module';

export default createWorker([dohGuard]);
