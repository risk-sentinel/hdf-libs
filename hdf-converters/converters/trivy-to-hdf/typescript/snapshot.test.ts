import { runSnapshotTests } from '../../../shared/typescript/snapshot.js';
import { convertTrivyToHdf } from './converter.js';

// Asserts the same fixtures/expected/*.hdf.json goldens as the Go snapshot test.
runSnapshotTests('trivy-to-hdf', convertTrivyToHdf);
