import { Counter, Gauge, Histogram, Registry, collectDefaultMetrics } from 'prom-client';

/** One registry per process, exposed on GET /metrics in Prometheus text format. */
export class Metrics {
  readonly registry = new Registry();

  readonly records = new Counter({
    name: 'custody_records_total',
    help: 'Records consumed, by topic and outcome (accepted, rejected, redelivery).',
    labelNames: ['topic', 'outcome'] as const,
    registers: [this.registry],
  });

  readonly rejections = new Counter({
    name: 'custody_rejections_total',
    help: 'Records quarantined, by rejection reason.',
    labelNames: ['reason'] as const,
    registers: [this.registry],
  });

  readonly lagMs = new Histogram({
    name: 'custody_append_to_processed_ms',
    help: 'Broker append time to processed, per record.',
    labelNames: ['topic'] as const,
    buckets: [1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000],
    registers: [this.registry],
  });

  readonly produced = new Counter({
    name: 'custody_produced_total',
    help: 'Envelopes produced, by topic and event type.',
    labelNames: ['topic', 'type'] as const,
    registers: [this.registry],
  });

  readonly assigned = new Gauge({
    name: 'custody_assigned_partitions',
    help: 'Partitions currently assigned to this instance.',
    labelNames: ['topic'] as const,
    registers: [this.registry],
  });

  constructor(labels: { service: string; instance: string }) {
    this.registry.setDefaultLabels(labels);
    collectDefaultMetrics({ register: this.registry });
  }
}
