namespace VehicleVision.PleasanterTools.McpOAuthWrapper.AccessRules;

/// <summary>グループの親子関係（Pleasanter の GroupChildren。GroupId が親、ChildId が子）。</summary>
public readonly record struct GroupEdge(int ParentId, int ChildId);

/// <summary>入れ子のグループを親へ向けて展開した結果。</summary>
/// <param name="GroupIds">直接所属と、そこから親へたどれるグループ。</param>
/// <param name="LimitExceeded">深さまたは件数の上限で、展開を打ち切った。</param>
public sealed record GroupExpansion(IReadOnlySet<int> GroupIds, bool LimitExceeded);

/// <summary>
/// グループの親子関係。子グループの所属者は、親グループの所属者でもある。
/// 循環は訪問済みの集合で止め、深さと件数に上限を設ける。無効なグループは通らない。
/// </summary>
public sealed class GroupHierarchy
{
    public static GroupHierarchy Empty { get; } = new([], []);

    private readonly Dictionary<int, List<int>> parentsByChild = [];
    private readonly HashSet<int> disabled;

    public GroupHierarchy(IEnumerable<GroupEdge> edges, IEnumerable<int> disabledGroupIds)
    {
        disabled = [.. disabledGroupIds];
        foreach (var edge in edges)
        {
            if (!parentsByChild.TryGetValue(edge.ChildId, out var parents))
            {
                parents = [];
                parentsByChild[edge.ChildId] = parents;
            }

            parents.Add(edge.ParentId);
        }
    }

    public GroupExpansion ExpandToAncestors(IEnumerable<int> directGroupIds, int maxDepth, int maxGroups)
    {
        var visited = new HashSet<int>();
        var frontier = new List<int>();
        foreach (var id in directGroupIds)
        {
            if (!disabled.Contains(id) && visited.Add(id))
            {
                frontier.Add(id);
            }
        }

        if (visited.Count > maxGroups)
        {
            return new GroupExpansion(visited, true);
        }

        var depth = 0;
        while (frontier.Count > 0)
        {
            var next = new List<int>();
            foreach (var group in frontier)
            {
                if (!parentsByChild.TryGetValue(group, out var parents))
                {
                    continue;
                }

                foreach (var parent in parents)
                {
                    if (disabled.Contains(parent) || visited.Contains(parent))
                    {
                        continue;
                    }

                    // まだ見ていない親がいるのに深さの上限に達した場合は、打ち切りとして扱う。
                    if (depth >= maxDepth)
                    {
                        return new GroupExpansion(visited, true);
                    }

                    visited.Add(parent);
                    if (visited.Count > maxGroups)
                    {
                        return new GroupExpansion(visited, true);
                    }

                    next.Add(parent);
                }
            }

            frontier = next;
            depth++;
        }

        return new GroupExpansion(visited, false);
    }
}
