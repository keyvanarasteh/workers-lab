import { createWorker } from '@workers-lab/engine';
import firewallLogAlarm from './module';

export default createWorker([firewallLogAlarm]);
