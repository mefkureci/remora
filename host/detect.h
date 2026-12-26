#ifndef DETECT_H
#define DETECT_H

#include "summary.h"

/*
 * Correlation engine: turns the raw counters in a SummaryAccumulator into a few
 * named, higher-confidence findings. A single suspicious API is weak; several
 * that fit one story together are worth reporting as one conclusion.
 *
 * Findings are leads for an analyst, never proof. Titles and evidence lines are
 * English keys so the UI can translate them; dynamic counts are appended after.
 */
#define DETECT_MAX_FINDINGS  16
#define DETECT_MAX_EVIDENCE  5

typedef enum { DETECT_LOW, DETECT_MEDIUM, DETECT_HIGH } DetectConfidence;

typedef struct {
    const char *id;                 /* stable slug, never translated */
    const char *title;              /* English key for T() */
    DetectConfidence confidence;
    char evidence[DETECT_MAX_EVIDENCE][192];  /* already formatted (English + numbers) */
    int evidence_count;
} DetectFinding;

/* Writes up to max findings, most confident first; returns the count. */
int DetectRun(const SummaryAccumulator *acc, DetectFinding *out, int max);

const char *DetectConfidenceName(DetectConfidence c);  /* English key */

#endif
