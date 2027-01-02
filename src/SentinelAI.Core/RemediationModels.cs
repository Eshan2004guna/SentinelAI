using System;
using System.Collections.Generic;
using System.Linq;

namespace SentinelAI.Core;

public enum RecheckOutcome
{
    ChecklistIncomplete,
    NeedsFreshData,
    InconclusiveCoverage,
    StillObserved,
    DifferentOrUnknownScope,
    NotObservedInNewSnapshot
}

public sealed record RemediationRecipe(string RuleId, string Module, string Title,
    string Caution, IReadOnlyList<string> Steps, bool WindowsSecurityRelevant = false);

public sealed record RemediationRecheck(RecheckOutcome Outcome, DateTimeOffset CheckedAt,
    DateTimeOffset? SourceObservedAt, string Explanation);

