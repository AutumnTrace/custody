import 'reflect-metadata';
import { startService } from '@custody/platform';
import { DetectorModule } from './detector.module.ts';

await startService(DetectorModule);
