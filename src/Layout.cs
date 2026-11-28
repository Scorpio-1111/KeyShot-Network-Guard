using System;
using System.Drawing;
using System.Windows.Forms;

namespace KeyShotGuard
{
    internal sealed partial class GuardForm
    {
        float layoutScale;
        TableLayoutPanel section;
        FlowLayoutPanel utilities;
        int Px(int value) { return (int)Math.Round(value * layoutScale); }

        static TableLayoutPanel Table(int columns)
        {
            var table = new TableLayoutPanel {
                ColumnCount = columns, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Dock = DockStyle.Top, Margin = Padding.Empty, Padding = Padding.Empty
            };
            table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
            return table;
        }

        Label FormatLabel(Label label, float points, bool bold)
        {
            label.Font = new Font(Font.FontFamily,points,bold ? FontStyle.Bold : FontStyle.Regular);
            label.AutoSize = true;
            label.UseMnemonic = false;
            label.TextAlign = ContentAlignment.MiddleLeft;
            label.Dock = DockStyle.Fill;
            label.Margin = Padding.Empty;
            return label;
        }

        Button FormatButton(Button button, bool primary)
        {
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderColor = primary ? Color.FromArgb(32,32,32) : Color.Silver;
            button.BackColor = primary ? Color.FromArgb(32,32,32) : Color.White;
            button.ForeColor = primary ? Color.White : Color.Black;
            button.UseVisualStyleBackColor = false;
            button.AutoSize = true;
            button.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            button.Padding = new Padding(Px(9),Px(3),Px(9),Px(3));
            button.Margin = Padding.Empty;
            button.Cursor = Cursors.Hand;
            return button;
        }

        FlowLayoutPanel Buttons(bool primary, params Button[] buttons)
        {
            var row = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink, Margin = Padding.Empty, WrapContents = true };
            foreach (Button button in buttons) {
                FormatButton(button,primary && button == enable);
                button.Margin = new Padding(0,0,Px(8),Px(4));
                row.Controls.Add(button);
            }
            return row;
        }

        void BuildLayout()
        {
            AutoScaleMode = AutoScaleMode.None;
            using (Graphics graphics = CreateGraphics()) layoutScale = graphics.DpiX / 96f;
            Font = new Font("Microsoft YaHei UI",10);
            StartPosition = FormStartPosition.CenterScreen;
            Text = "KeyShot Network Guard";
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            BackColor = Color.White;
            Size work = Screen.FromControl(this).WorkingArea.Size;
            MinimumSize = new Size(Math.Min(Px(485),work.Width),Math.Min(Px(290),work.Height));
            Size ideal = SizeFromClientSize(new Size(Px(710),Px(498)));
            Size = new Size(Math.Min(ideal.Width,work.Width),Math.Min(ideal.Height,work.Height));

            var scroll = new Panel { AutoScroll = true, Dock = DockStyle.Fill, TabStop = false };
            Controls.Add(scroll);
            var page = Table(1);
            scroll.Controls.Add(page);

            var banner = Table(2);
            banner.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            banner.Padding = new Padding(Px(22),Px(12),Px(22),Px(15));
            banner.BackColor = Color.FromArgb(25,25,25);
            banner.ForeColor = Color.White;
            banner.Controls.Add(FormatLabel(title,10,true),0,0);
            banner.Controls.Add(FormatButton(language,false),1,0);
            banner.Controls.Add(FormatLabel(state,20,true),0,1);
            banner.SetColumnSpan(state,2);
            state.Margin = new Padding(0,Px(5),0,Px(3));
            banner.Controls.Add(FormatLabel(subtitle,9.5f,false),0,2);
            banner.SetColumnSpan(subtitle,2);
            subtitle.ForeColor = Color.Gainsboro;
            page.Controls.Add(banner,0,0);

            var body = Table(1);
            body.Padding = new Padding(Px(22),Px(14),Px(22),Px(14));
            page.Controls.Add(body,0,1);
            section = Table(2);
            section.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            section.Controls.Add(FormatLabel(heading,13,true),0,0);
            utilities = Buttons(false,showLog,update,about);
            utilities.WrapContents = false;
            about.Margin = new Padding(0,0,0,Px(4));
            section.Controls.Add(utilities,1,0);
            body.Controls.Add(section,0,0);

            var fields = Table(2);
            fields.ColumnStyles.Clear();
            fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
            fields.Margin = new Padding(0,Px(7),0,Px(9));
            for (int i=0;i<keys.Length;i++) {
                keys[i] = FormatLabel(new Label(),10,false);
                keys[i].ForeColor = Color.DimGray;
                keys[i].Margin = new Padding(0,Px(5),Px(18),Px(5));
                keys[i].TextAlign = ContentAlignment.TopLeft;
                values[i] = FormatLabel(new Label(),10,false);
                values[i].Margin = new Padding(0,Px(5),0,Px(5));
                values[i].TextAlign = ContentAlignment.TopLeft;
                fields.Controls.Add(keys[i],0,i);
                fields.Controls.Add(values[i],1,i);
            }
            body.Controls.Add(fields,0,1);
            body.Controls.Add(Buttons(false,browse,details,refresh),0,2);
            var actions = Buttons(true,enable,disable);
            actions.Margin = new Padding(0,Px(6),0,0);
            body.Controls.Add(actions,0,3);
            body.Controls.Add(FormatLabel(footer,9,false),0,4);
            footer.ForeColor = Color.DimGray;
            footer.Margin = new Padding(0,Px(6),0,0);
            section.SizeChanged += delegate { ArrangeHeading(); };
        }

        void ArrangeHeading()
        {
            int needed = heading.GetPreferredSize(Size.Empty).Width + Px(12) +
                utilities.GetPreferredSize(Size.Empty).Width;
            bool stacked = section.ClientSize.Width < needed;
            if (stacked == (section.GetRow(utilities) == 1)) return;
            section.SuspendLayout();
            section.SetCellPosition(utilities,new TableLayoutPanelCellPosition(stacked ? 0 : 1,stacked ? 1 : 0));
            section.SetColumnSpan(utilities,stacked ? 2 : 1);
            section.SetColumnSpan(heading,stacked ? 2 : 1);
            utilities.Margin = new Padding(0,stacked ? Px(6) : 0,0,0);
            section.ResumeLayout(true);
        }
    }
}
