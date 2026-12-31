# SentinelTI documentation

Start with the [quick start](../README.md#quick-start) to run SentinelTI or the [roadmap](ROADMAP.md) to pick up the next improvement.

## Run and maintain the app

- [Frontend setup and gateway](../sentinelti/frontend/README.md)
- [CLI examples](../README.md#cli-usage) and [HTTP API](../README.md#http-api)
- [AI explanations](AI_cheatsheet.md)
- [Testing](../README.md#testing)
- [Vercel and Render deployment checklist](VERCEL_RENDER_DEPLOYMENT.md)

## Evaluate a model

Start with the [external dataset audit and model comparison](model_metrics/source_audit_v1/README.md) and [offline replay](model_metrics/HOLDOUT_REPLAY.md).

1. Read the [historical results and limitations](../README.md#model-evaluation) and [format experiments](model_metrics/FORMAT_SHORTCUT_RESULTS.md).
2. Review the [proposed acceptance criteria](model_metrics/model_acceptance.md) before selecting data or thresholds.
3. Follow the [reviewed data contract](model_metrics/REVIEWED_SUPPLEMENT_CONTRACT.md) and [supplemental schema](model_metrics/supplemental_data_schema.md).
4. Consult the [training guide](training_cheatsheet.md) and [experiment artifact policy](model_metrics/FORMAT_SHORTCUT_EXPERIMENTS.md). Keep candidates separate from the saved application models.

## Project history

The [build log](progress/README.md) preserves early screenshots and implementation notes. The [metrics directory](model_metrics/) contains historical reports and experiment manifests.
