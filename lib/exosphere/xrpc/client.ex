defmodule Exosphere.XRPC.Client do
  @moduledoc """
  Public-facing XRPC client built on top of `Exosphere.ATProto.XRPC.Client`.
  """

  alias Exosphere.ATProto.HTTP
  alias Exosphere.ATProto.XRPC.Client, as: ATClient

  @type t :: ATClient.t()

  @doc """
  Create a new XRPC client.

  See `Exosphere.ATProto.XRPC.Client.new/2` for options.
  """
  @spec new(String.t(), keyword()) :: t()
  defdelegate new(base_url, opts \\ []), to: ATClient

  @doc """
  Set the access token on a client.
  """
  @spec with_token(t(), String.t()) :: t()
  defdelegate with_token(client, token), to: ATClient

  @doc """
  Make an XRPC query (HTTP GET).
  """
  @spec query(t(), String.t(), keyword() | map()) ::
          {:ok, HTTP.json_term()} | {:error, ATClient.error()}
  defdelegate query(client, nsid, params \\ []), to: ATClient

  @doc """
  Make an XRPC procedure (HTTP POST).

  Omit `body` for a procedure with no `input`: nothing is sent. See
  `Exosphere.ATProto.XRPC.Client.procedure/4`.
  """
  @spec procedure(t(), String.t(), ATClient.procedure_body()) ::
          {:ok, HTTP.json_term()} | {:error, ATClient.error()}
  defdelegate procedure(client, nsid, body \\ nil), to: ATClient

  @doc """
  Upload a blob to the PDS.
  """
  @spec upload_blob(t(), binary(), String.t()) :: {:ok, map()} | {:error, ATClient.error()}
  def upload_blob(%ATClient{} = client, data, content_type)
      when is_binary(data) and is_binary(content_type) do
    ATClient.upload_blob(client, data, content_type)
  end
end
