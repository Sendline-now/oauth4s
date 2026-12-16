package oauth4s.it

import java.nio.file.{Files, Path, Paths}
import java.nio.charset.StandardCharsets

import org.scalatest.wordspec.AnyWordSpec
import org.scalatest.matchers.should.Matchers

import scala.jdk.CollectionConverters.given

final class DocsItSpec extends AnyWordSpec, Matchers:
  private val Artifact = """"now\.sendline"\s+%%\s+"(oauth4s-[a-z0-9-]+)"\s+%\s+"([^"]+)"""".r
  private val Link     = """\]\((?![a-z]+:)([^)#\s]*)(?:#([^)\s]+))?\)""".r

  private val root: Path              = Paths.get(sys.props("oauth4s.root"))
  private val guides: List[String]    = markdown("docs").filterNot(_ == "docs/README.md")
  private val taught: List[String]    = "README.md" :: "RECIPES.md" :: guides
  private val documents: List[String] = markdown("") ++ markdown("docs")

  private val examples: List[String] =
    val stream = Files.walk(Paths.get(sys.props("oauth4s.examples")))
    try stream.iterator.asScala.filter(_.toString.endsWith(".scala")).map(file => squeezed(Files.readString(file))).toList
    finally stream.close()

  private def markdown(folder: String): List[String] =
    val stream = Files.list(root.resolve(folder))
    try stream.iterator.asScala.map(root.relativize(_).toString.replace('\\', '/')).filter(_.endsWith(".md")).toList.sorted
    finally stream.close()

  private def squeezed(text: String): String = text.filterNot(_.isWhitespace)

  private def document(name: String): String = Files.readString(root.resolve(name), StandardCharsets.UTF_8)

  private def blocksOf(text: String): List[List[String]] =
    text.linesIterator
      .foldLeft((List.empty[List[String]], Option.empty[List[String]])) {
        case ((done, None), line) if line.trim == "```scala"   => (done, Some(Nil))
        case ((done, Some(block)), line) if line.trim == "```" => (done :+ block, None)
        case ((done, Some(block)), line)                       => (done, Some(block :+ line))
        case (acc, _)                                          => acc
      }
      ._1

  private def uncompiled(name: String): List[String] =
    blocksOf(document(name))
      .filterNot(_.exists(_.contains("libraryDependencies")))
      .filterNot(block => examples.exists(_.contains(squeezed(block.mkString("\n")))))
      .map(_.find(_.trim.nonEmpty).getOrElse(""))

  private def slug(heading: String): String =
    heading.toLowerCase.filter(char => char.isLetterOrDigit || char == '-' || char == '_' || char == ' ').trim.replace(' ', '-')

  private def prose(text: String): List[String] =
    text.linesIterator
      .foldLeft((List.empty[String], false)) { case ((kept, fenced), line) =>
        if line.startsWith("```")
        then (kept, !fenced)
        else (if fenced then kept else kept :+ line, fenced)
      }
      ._1

  private def headings(file: Path): Set[String] =
    prose(Files.readString(file, StandardCharsets.UTF_8)).filter(_.startsWith("#")).map(line => slug(line.dropWhile(_ == '#'))).toSet

  private def broken(name: String): List[String] =
    val file = root.resolve(name)

    for
      line   <- prose(document(name))
      found  <- Link.findAllMatchIn(line.replaceAll("`[^`]*`", "")).toList
      target  = found.group(1)
      other   = if target.isEmpty then file else file.resolveSibling(target).normalize
      anchor  = Option(found.group(2))
      isFound = Files.exists(other) && anchor.forall(name => headings(other).contains(name))
      if !isFound
    yield s"$name: ${found.matched}"
  end broken

  "the README, the guides and the recipes" should {
    "show only Scala that compiles, every block copied from an example under it/src/test/scala/oauth4s/it/docs" in {
      taught.flatMap(uncompiled) shouldBe Nil
    }

    "leave no guide without an example" in {
      (guides.size, guides.filter(name => blocksOf(document(name)).isEmpty), taught.map(name => blocksOf(document(name)).size).sum >= 50) shouldBe (11, Nil, true)
    }

    "ask for the artifacts of the version the build publishes" in {
      val asked = taught.flatMap(name => Artifact.findAllMatchIn(document(name)).map(found => found.group(1) -> found.group(2)))

      (asked.size >= 8, asked.filterNot(_._2 == sys.props("oauth4s.version"))) shouldBe (true, Nil)
    }
  }

  "the index of the guides" should {
    "list every guide, and so should the README" in {
      val names = guides.map(_.stripPrefix("docs/"))

      (names.filterNot(name => document("docs/README.md").contains(s"]($name)")), names.filterNot(name => document("README.md").contains(s"](docs/$name)"))) shouldBe (
        Nil,
        Nil
      )
    }
  }

  "every document" should {
    "link only to files and headings that are there" in {
      documents.flatMap(broken) shouldBe Nil
    }
  }
