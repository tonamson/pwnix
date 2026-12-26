package report

import (
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
)

// RenderProfile deterministically renders the document through the selected
// profile and language into structured blocks and Markdown.
func RenderProfile(doc *Document, lang string) (RenderedReport, error) {
	return renderProfileWithNarrative(doc, lang, "")
}

func RenderProfileMarkdown(doc *Document, lang string) (string, error) {
	rr, err := RenderProfile(doc, lang)
	if err != nil {
		return "", err
	}
	return rr.Markdown, nil
}

func renderProfileWithNarrative(doc *Document, lang, narrative string) (RenderedReport, error) {
	if doc == nil {
		return RenderedReport{}, errors.New("report: document is nil")
	}
	lang = normalizeProfileLang(lang)
	if !doc.Profile.Valid() {
		return RenderedReport{}, fmt.Errorf("report: unknown profile %q", doc.Profile)
	}
	var sections []ProfileSection
	switch doc.Profile {
	case domain.ReportProfileBugBounty:
		sections = sectionBlocksBugBounty(doc, lang)
	case domain.ReportProfileClientRedteam:
		sections = sectionBlocksClientRedteam(doc, lang)
	case domain.ReportProfileAPTAttack:
		sections = sectionBlocksAPT(doc, lang)
	case domain.ReportProfileTechnicalWriteup:
		sections = sectionBlocksTechnical(doc, lang)
	case domain.ReportProfilePartnerRedteam:
		sections = sectionBlocksPartnerRedteam(doc, lang)
	default:
		return RenderedReport{}, fmt.Errorf("report: unknown profile %q", doc.Profile)
	}
	if narrative != "" {
		// Insert the narrative as a paragraph immediately after the first
		// heading; headings and their order are unchanged.
		if len(sections) > 0 {
			block := paraBlock(narrative)
			blocks := make([]Block, 0, len(sections[0].Blocks)+1)
			blocks = append(blocks, sections[0].Blocks[0], block)
			blocks = append(blocks, sections[0].Blocks[1:]...)
			sections[0].Blocks = blocks
			md, err := renderBlocksMarkdown(blocks)
			if err != nil {
				return RenderedReport{}, err
			}
			sections[0].Markdown = md
		}
	}
	headingOrder := make([]string, 0, len(sections))
	allBlocks := []Block{}
	var md strings.Builder
	for _, sec := range sections {
		headingOrder = append(headingOrder, sec.Heading)
		allBlocks = append(allBlocks, sec.Blocks...)
		secMD, err := renderBlocksMarkdown(sec.Blocks)
		if err != nil {
			return RenderedReport{}, err
		}
		sec.Markdown = secMD
		md.WriteString(secMD)
	}
	summary := deterministicSummary(doc, lang)
	return RenderedReport{
		Profile: doc.Profile, Language: lang, Markdown: strings.TrimRight(md.String(), "\n") + "\n",
		Sections: sections, HeadingOrder: headingOrder, Blocks: allBlocks,
		Narrative: narrative, Summary: summary,
	}, nil
}

func renderBlocksMarkdown(blocks []Block) (string, error) {
	var b strings.Builder
	for _, blk := range blocks {
		switch blk.Kind {
		case BlockHeading:
			level := blk.Level
			if level < 2 {
				level = 2
			}
			if level > 4 {
				level = 4
			}
			b.WriteString(strings.Repeat("#", level) + " " + blk.Text + "\n\n")
		case BlockParagraph:
			b.WriteString(blk.Text + "\n\n")
		case BlockList:
			if len(blk.Items) == 0 {
				b.WriteString("\n")
				continue
			}
			for i, item := range blk.Items {
				b.WriteString(fmt.Sprintf("%d. %s\n", i+1, item))
			}
			b.WriteString("\n")
		case BlockCode:
			text := strings.ReplaceAll(blk.Text, "```", "'''")
			b.WriteString("```\n" + text + "\n```\n\n")
		case BlockTable:
			if len(blk.Rows) == 0 {
				continue
			}
			cols := len(blk.Rows[0])
			writeRow := func(row []string) {
				b.WriteString("|")
				for i := 0; i < cols; i++ {
					cell := ""
					if i < len(row) {
						cell = strings.ReplaceAll(row[i], "|", "/")
					}
					b.WriteString(" " + cell + " |")
				}
				b.WriteString("\n")
			}
			writeRow(blk.Rows[0])
			b.WriteString("|")
			for i := 0; i < cols; i++ {
				b.WriteString(" --- |")
			}
			b.WriteString("\n")
			for _, row := range blk.Rows[1:] {
				writeRow(row)
			}
			b.WriteString("\n")
		case BlockLink:
			u, ok := safeHTTPURL(blk.Href)
			if !ok {
				return "", errors.New("report: unsafe block link")
			}
			text := blk.LinkText
			if text == "" {
				text = u
			}
			b.WriteString("[" + text + "](" + strings.ReplaceAll(u, ")", "%29") + ")\n\n")
		default:
			return "", fmt.Errorf("report: unknown block kind %q", blk.Kind)
		}
	}
	return b.String(), nil
}
