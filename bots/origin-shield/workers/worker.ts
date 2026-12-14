import { createWorker } from '@workers-lab/engine';
import originShield from './module';

export default createWorker([originShield]);
