defmodule Exosphere.Lexicon.GeneratorTest do
  @moduledoc """
  Golden-file tests: regeneration must be deterministic and match the
  committed generated modules byte-for-byte. Run `mix exosphere.gen.lexicons`
  and commit the result when the generator changes intentionally.
  """

  use ExUnit.Case, async: true

  alias Exosphere.Lexicon.{Generator, Parser}

  @output_dir "lib/exosphere"

  test "generated files on disk match regeneration (no drift)" do
    {:ok, lexicons} = Parser.parse_dir("priv/lexicons")

    for %{path: rel, code: code} <- Generator.generate(lexicons) do
      path = Path.join(@output_dir, rel)
      assert File.exists?(path), "missing generated file: #{path}"
      assert File.read!(path) == code, "drifted generated file: #{path}"
    end
  end

  test "generates the expected module set" do
    {:ok, lexicons} = Parser.parse_dir("priv/lexicons")

    modules =
      lexicons
      |> Generator.generate()
      |> Enum.map(& &1.module)
      |> MapSet.new()

    assert MapSet.subset?(
             MapSet.new([
               Exosphere.Bsky.Feed.Post,
               Exosphere.Bsky.Feed.Post.ReplyRef,
               Exosphere.Bsky.Feed.Post.Entity,
               Exosphere.Bsky.Feed.Post.TextSlice,
               Exosphere.Bsky.Richtext.Facet,
               Exosphere.Bsky.Richtext.Facet.ByteSlice,
               Exosphere.Bsky.Richtext.Facet.Mention,
               Exosphere.Bsky.Richtext.Facet.Link,
               Exosphere.Bsky.Richtext.Facet.Tag,
               Exosphere.Bsky.Embed.Images,
               Exosphere.Bsky.Embed.Images.Image,
               Exosphere.Bsky.Embed.External,
               Exosphere.Bsky.Embed.External.External,
               Exosphere.Bsky.Embed.Record,
               Exosphere.Bsky.Graph.Follow,
               Exosphere.ATProto.Repo.StrongRef,
               Exosphere.ATProto.Label.Defs.SelfLabels,
               Exosphere.Community.Interaction.Like
             ]),
             modules
           )
  end

  test "modules nest to mirror their NSID paths" do
    {:ok, lexicons} = Parser.parse_dir("priv/lexicons")
    paths = MapSet.new(Generator.generate(lexicons), & &1.path)

    assert "bsky/feed/post.ex" in paths
    assert "bsky/feed/post/reply_ref.ex" in paths
    assert "bsky/richtext/facet.ex" in paths
    assert "bsky/richtext/facet/byte_slice.ex" in paths
    assert "bsky/embed/images.ex" in paths
    assert "community/interaction/like.ex" in paths
    assert "atproto/repo/strong_ref.ex" in paths
    assert "atproto/label/defs/self_labels.ex" in paths
  end

  # Host-app generation: --dir seeds only the host lexicons, but refs
  # resolve against the corpus passed alongside, and modules land under
  # the host's namespace.
  @host_lexicon %{
    "lexicon" => 1,
    "id" => "pub.oysters.comment",
    "defs" => %{
      "main" => %{
        "type" => "record",
        "key" => "tid",
        "record" => %{
          "type" => "object",
          "required" => ["subject"],
          "properties" => %{
            "subject" => %{"type" => "ref", "ref" => "com.atproto.repo.strongRef"}
          }
        }
      }
    }
  }

  test "seeds + base + external generate host modules referencing library modules" do
    {:ok, corpus} = Parser.parse_dir("priv/lexicons")
    {:ok, ours} = Parser.parse(@host_lexicon)
    lexicons = Map.put(corpus, "pub.oysters.comment", ours)

    # The module map the library's own generation produces — what a host
    # app's dependency already has compiled
    external =
      corpus
      |> Generator.generate()
      |> Map.new(&{{&1.nsid, &1.def_name || "main"}, &1.module})

    specs =
      Generator.generate(lexicons,
        base: Oysters,
        seeds: ["pub.oysters.comment"],
        external: external
      )

    modules = Enum.map(specs, & &1.module)

    # Only the host record generates; the corpus strongRef it references
    # points at the library's compiled module instead of duplicating a
    # second struct under the host namespace
    assert modules == [Oysters.Pub.Oysters.Comment]
    refute Oysters.ATProto.Repo.StrongRef in modules

    comment = hd(specs)
    assert comment.path == "pub/oysters/comment.ex"
    assert comment.code =~ "subject: Exosphere.ATProto.Repo.StrongRef.t()"
  end

  test "rules map a host authority to a non-stuttering namespace" do
    {:ok, corpus} = Parser.parse_dir("priv/lexicons")
    {:ok, ours} = Parser.parse(@host_lexicon)
    lexicons = Map.put(corpus, "pub.oysters.comment", ours)

    external =
      corpus |> Generator.generate() |> Map.new(&{{&1.nsid, &1.def_name || "main"}, &1.module})

    specs =
      Generator.generate(lexicons,
        base: Oysters,
        seeds: ["pub.oysters.comment"],
        external: external,
        rules: [{"pub.oysters.", ["Lexicons"]}]
      )

    assert [%{module: Oysters.Lexicons.Comment, path: "lexicons/comment.ex"}] = specs
  end

  # app.bsky.* so the endpoint generator picks them up; no corpus procedure in
  # those namespaces lacks an `input` today, so these stand in for one.
  @no_input_procedure %{
    "lexicon" => 1,
    "id" => "app.bsky.nobodytest.ping",
    "defs" => %{"main" => %{"type" => "procedure", "description" => "No input."}}
  }

  @no_input_procedure_with_params %{
    "lexicon" => 1,
    "id" => "app.bsky.nobodytest.pingWith",
    "defs" => %{
      "main" => %{
        "type" => "procedure",
        "parameters" => %{
          "type" => "params",
          "properties" => %{"actor" => %{"type" => "string"}}
        }
      }
    }
  }

  @input_procedure %{
    "lexicon" => 1,
    "id" => "app.bsky.nobodytest.say",
    "defs" => %{
      "main" => %{
        "type" => "procedure",
        "input" => %{
          "encoding" => "application/json",
          "schema" => %{"type" => "object", "properties" => %{}}
        }
      }
    }
  }

  test "procedures with no lexicon input send a nil body and take no body argument" do
    {:ok, corpus} = Parser.parse_dir("priv/lexicons")
    {:ok, ping} = Parser.parse(@no_input_procedure)
    {:ok, ping_with} = Parser.parse(@no_input_procedure_with_params)
    {:ok, say} = Parser.parse(@input_procedure)

    lexicons =
      corpus
      |> Map.put("app.bsky.nobodytest.ping", ping)
      |> Map.put("app.bsky.nobodytest.pingWith", ping_with)
      |> Map.put("app.bsky.nobodytest.say", say)

    assert %{code: code} =
             lexicons
             |> Generator.generate()
             |> Enum.find(&(&1.module == Exosphere.Bsky.Nobodytest))

    assert code =~ "def ping(client) do"
    assert code =~ ~s|Client.procedure("app.bsky.nobodytest.ping", nil)|
    assert code =~ "def ping_with(client, params \\\\ []) do"
    assert code =~ ~r/Client\.procedure\(\s*"app\.bsky\.nobodytest\.pingWith",\s*nil,/

    # With an input, the default stays an empty JSON object.
    assert code =~ "def say(client, body \\\\ %{})"
  end

  test "default base and seeds are unchanged (no opts)" do
    {:ok, lexicons} = Parser.parse_dir("priv/lexicons")

    assert Enum.any?(Generator.generate(lexicons), &(&1.module == Exosphere.Bsky.Feed.Post))
  end
end
