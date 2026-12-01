from action1_mcp.exceptions import Action1MCPError
from action1_mcp.failure_disposition import failure_disposition
from action1_mcp.mcp_models.workflows import WorkflowSource, WorkflowSourceFailure


def source_failure(source: WorkflowSource, error: Action1MCPError) -> WorkflowSourceFailure:
    disposition = failure_disposition(error)
    if disposition is None:
        raise error
    return WorkflowSourceFailure(source=source, failure=disposition)
