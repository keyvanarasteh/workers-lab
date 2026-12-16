import { createWorker } from '@workers-lab/engine';
import oslabBridge from './module';

export default createWorker([oslabBridge]);
